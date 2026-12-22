package local.fonelink

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

private const val PORT = 47653
private const val VERSION = 1
private const val OP_PAIR = 1
private const val OP_SEND = 2
private const val OP_FETCH = 3
private const val MAX_CHUNK = 64 * 1024
private const val ITERATIONS = 200_000
private const val KEY_ALIAS = "fonelink"

/** Shown to the user as is. */
class LinkException(message: String) : IOException(message)

/** This phone's identity and the one PC it trusts. It only ever connects out, and only to private addresses. */
class Link(context: Context) {
    private val prefs = context.getSharedPreferences("link", Context.MODE_PRIVATE)

    val pcName: String? get() = prefs.getString("name", null)

    fun unpair() {
        prefs.edit().clear().commit()
        keyStore().deleteEntry(KEY_ALIAS) // the next pairing starts from a new key
    }

    fun pair(typedCode: String, typedAddress: String) {
        val code = typedCode.uppercase().filter { it.isLetterOrDigit() }.replace('O', '0').replace('I', '1').replace('L', '1')
        if (code.length != 12 || code.any { it > 'Z' }) throw LinkException("The code has 12 letters and numbers. Check it and try again.")
        val candidates = if (typedAddress.isBlank()) discover() else listOf(parseAddress(typedAddress.trim()))
        if (!candidates.all { it.isPrivate() }) throw LinkException("That isn't a local network address.")
        if (candidates.isEmpty()) throw LinkException("No PC found. Check that both are on the same network, or enter the PC's IP address.")

        var refused = false
        for (address in candidates) {
            try {
                open(address, trusted = null).use { pc ->
                    val key = deriveKey(code, pc.fingerprint, sha256(identity().certificate.encoded))
                    pc.output.writeByte(OP_PAIR)
                    pc.output.write(proof(key, "phone"))
                    pc.output.writeText(Build.MODEL)
                    pc.output.flush()
                    if (pc.input.readUnsignedByte() != 1) { refused = true; return@use }
                    // Until this matches, the other end could be anyone.
                    val answer = ByteArray(32).also(pc.input::readFully)
                    if (!MessageDigest.isEqual(answer, proof(key, "pc"))) { refused = true; return@use }
                    val name = pc.input.readText(200).filterNot(Char::isISOControl).take(40)
                    prefs.edit().putString("pc", pc.fingerprint.toHex()).putString("name", name)
                        .putString("address", address.hostAddress).commit()
                    pc.output.writeByte(1)
                    pc.output.flush()
                    return
                }
            } catch (_: IOException) { } // not our PC, or its pairing window is closed
        }
        throw LinkException(if (refused) "Wrong code. Check it and try again." else "Your PC isn't ready to pair. Choose Pair phone on it, then try again.")
    }

    /** Connects to the paired PC, looking for it again if its address has changed. */
    fun connect(): Connection {
        val trusted = prefs.getString("pc", null) ?: throw LinkException("Pair this phone with your PC first.")
        val last = prefs.getString("address", null)?.let(::parseAddress)
        if (last != null) try { return open(last, trusted) } catch (_: IOException) { }
        for (address in discover()) {
            if (address == last) continue
            try {
                return open(address, trusted).also { prefs.edit().putString("address", address.hostAddress).apply() }
            } catch (_: IOException) { }
        }
        throw LinkException("Can't reach $pcName. Check that fonelink is running there and both are on the same network.")
    }

    // With trusted == null (pairing) any certificate gets through, and pair() then has to prove who it belongs to.
    private fun open(address: InetAddress, trusted: String?): Connection {
        if (!address.isPrivate()) throw LinkException("That isn't a local network address.")
        val tls = SSLContext.getInstance("TLSv1.3")
        tls.init(arrayOf(PhoneKey(identity())), arrayOf(PinnedCertificate(trusted)), null)
        val socket = tls.socketFactory.createSocket() as SSLSocket
        try {
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(address, PORT), 3_000)
            socket.soTimeout = 10_000
            socket.startHandshake()
            val connection = Connection(socket, sha256(socket.session.peerCertificates[0].encoded))
            // In TLS 1.3 the PC may still refuse our certificate after the handshake. This byte means it hasn't.
            if (connection.input.readUnsignedByte() != VERSION) throw LinkException("Update fonelink on both devices.")
            socket.soTimeout = 30_000
            return connection
        } catch (e: Throwable) {
            closeQuietly(socket)
            throw e
        }
    }

    /** Asks the local network for PCs running fonelink. Replies are only hints: open() checks the certificate. */
    private fun discover(): List<InetAddress> = try {
        DatagramSocket().use { socket ->
            socket.broadcast = true
            val question = "fonelink?".toByteArray()
            val everyone = InetAddress.getByAddress(ByteArray(4) { -1 })
            val found = LinkedHashSet<InetAddress>()
            repeat(3) {
                socket.send(DatagramPacket(question, question.size, everyone, PORT))
                val end = System.nanoTime() + 500_000_000
                while (found.size < 8) {
                    val left = (end - System.nanoTime()) / 1_000_000
                    if (left <= 0) break
                    socket.soTimeout = left.toInt().coerceAtLeast(1)
                    val reply = DatagramPacket(ByteArray(16), 16)
                    try { socket.receive(reply) } catch (_: SocketTimeoutException) { break }
                    if (String(reply.data, 0, reply.length) == "fonelink!" && reply.address.isPrivate()) found += reply.address
                }
                if (found.isNotEmpty()) return found.toList()
            }
            emptyList()
        }
    } catch (_: IOException) { emptyList() }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    // The private key is created inside Android's key store and can't leave it.
    private fun identity(): KeyStore.PrivateKeyEntry = synchronized(LOCK) {
        val store = keyStore()
        if (!store.containsAlias(KEY_ALIAS)) {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
                initialize(
                    KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                        .setCertificateSubject(X500Principal("CN=fonelink"))
                        .build()
                )
                generateKeyPair()
            }
        }
        store.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
    }

    private companion object { val LOCK = Any() }
}

/** An authenticated connection to the PC. */
class Connection(private val socket: SSLSocket, val fingerprint: ByteArray) : Closeable {
    val input = DataInputStream(socket.inputStream.buffered())
    val output = DataOutputStream(socket.outputStream.buffered(MAX_CHUNK + 4))

    /** [size] is -1 if unknown. Returns once the PC confirms it has saved the whole file. */
    fun send(name: String, size: Long, source: InputStream, progress: (Long) -> Unit) {
        output.writeByte(OP_SEND)
        output.writeText(name)
        output.writeLong(size)
        val buffer = ByteArray(MAX_CHUNK)
        var total = 0L
        while (true) {
            val count = source.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            output.writeInt(count)
            output.write(buffer, 0, count)
            total += count
            progress(total)
        }
        output.writeInt(0)
        output.flush()
        if (input.readUnsignedByte() != 1) throw IOException("Not saved")
    }

    /** Waits up to about 20 seconds for a file. Returns false if there was none. */
    fun fetch(receive: (name: String, size: Long, body: (OutputStream, (Long) -> Unit) -> Unit) -> Unit): Boolean {
        output.writeByte(OP_FETCH)
        output.flush()
        if (input.readUnsignedByte() != 1) return false
        receive(input.readText(1024), input.readLong(), ::readBody)
        output.writeByte(1) // saved, so the PC can drop it from its list
        output.flush()
        return true
    }

    private fun readBody(destination: OutputStream, progress: (Long) -> Unit) {
        val buffer = ByteArray(MAX_CHUNK)
        var total = 0L
        while (true) {
            val count = input.readInt()
            if (count == 0) return
            if (count !in 1..MAX_CHUNK) throw IOException("Bad chunk length")
            input.readFully(buffer, 0, count)
            destination.write(buffer, 0, count)
            total += count
            progress(total)
        }
    }

    override fun close() = closeQuietly(socket)
}

/** Accepts exactly one certificate, whatever its issuer or dates. With null, accepts any (pairing only). */
private class PinnedCertificate(private val trusted: String?) : X509TrustManager {
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        if (trusted != null && sha256(chain[0].encoded).toHex() != trusted) throw CertificateException("Not the paired PC")
    }
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = throw CertificateException()
    override fun getAcceptedIssuers() = emptyArray<X509Certificate>()
}

private class PhoneKey(private val entry: KeyStore.PrivateKeyEntry) : X509ExtendedKeyManager() {
    override fun chooseClientAlias(types: Array<String>?, issuers: Array<Principal>?, socket: Socket?) = KEY_ALIAS
    override fun getClientAliases(type: String?, issuers: Array<Principal>?) = arrayOf(KEY_ALIAS)
    override fun getCertificateChain(alias: String?) = arrayOf(entry.certificate as X509Certificate)
    override fun getPrivateKey(alias: String?): PrivateKey = entry.privateKey
    override fun chooseServerAlias(type: String?, issuers: Array<Principal>?, socket: Socket?): String? = null
    override fun getServerAliases(type: String?, issuers: Array<Principal>?): Array<String>? = null
}

// Must match Pairing.cs on the PC.
private fun deriveKey(code: String, pcFingerprint: ByteArray, phoneFingerprint: ByteArray): ByteArray =
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        .generateSecret(PBEKeySpec(code.toCharArray(), pcFingerprint + phoneFingerprint, ITERATIONS, 256)).encoded

private fun proof(key: ByteArray, role: String): ByteArray =
    Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(role.toByteArray()) }

private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }

// Digits only, so typing a host name can never cause a DNS lookup.
private fun parseAddress(text: String): InetAddress {
    val parts = text.split('.').map { it.toIntOrNull() }
    if (parts.size != 4 || parts.any { it == null || it !in 0..255 }) throw LinkException("Enter the address as four numbers, like 192.168.1.20.")
    return InetAddress.getByAddress(ByteArray(4) { parts[it]!!.toByte() })
}

private fun InetAddress.isPrivate() = this is Inet4Address && (isSiteLocalAddress || isLinkLocalAddress)

private fun DataOutputStream.writeText(text: String) {
    val bytes = text.toByteArray()
    writeShort(bytes.size)
    write(bytes)
}

private fun DataInputStream.readText(maxBytes: Int): String {
    val length = readUnsignedShort()
    if (length > maxBytes) throw IOException("Text too long")
    return String(ByteArray(length).also(::readFully))
}

private fun closeQuietly(socket: Closeable) = try { socket.close() } catch (_: IOException) { }
