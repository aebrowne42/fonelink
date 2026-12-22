package local.fonelink

import android.app.Activity
import android.app.AlertDialog
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.MimeTypeMap
import android.widget.EditText
import android.widget.TextView
import java.io.IOException
import kotlin.concurrent.thread

private const val PICK_FILES = 1
private const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

class MainActivity : Activity() {
    private lateinit var link: Link
    private lateinit var status: TextView
    private var receiver: Receiver? = null
    private var pendingShare: List<Uri> = emptyList()
    private var sending = 0
    private var pairing = false
    private var connectionNote = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.main)
        link = Link(applicationContext)
        status = findViewById(R.id.status)

        findViewById<View>(R.id.root).setOnApplyWindowInsetsListener { view, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            }
            insets
        }
        findViewById<View>(R.id.pair).setOnClickListener { pair() }
        findViewById<View>(R.id.unpair).setOnClickListener { confirmUnpair() }
        findViewById<View>(R.id.send).setOnClickListener {
            val pick = Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            startActivityForResult(pick, PICK_FILES)
        }

        // Don't send the same share again when Android recreates this screen or it is reopened from Recents.
        val reopened = savedInstanceState != null || intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (!reopened) pendingShare = sharedFiles(intent)
        if (Build.VERSION.SDK_INT >= 37 && checkSelfPermission(LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(LOCAL_NETWORK), 0)
        render()
    }

    override fun onStart() {
        super.onStart()
        startWork()
    }

    override fun onStop() {
        receiver?.stop()
        receiver = null
        super.onStop()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, results: IntArray) {
        if (results.isEmpty()) return
        if (allowed()) startWork() else status.text = "fonelink needs local network access to reach your PC. You can allow it in Android settings."
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != PICK_FILES || resultCode != RESULT_OK || data == null) return
        val clip = data.clipData
        send(if (clip != null) List(clip.itemCount) { clip.getItemAt(it).uri } else listOfNotNull(data.data))
    }

    private fun allowed() = Build.VERSION.SDK_INT < 37 || checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED

    private fun startWork() {
        if (!allowed()) return
        if (link.pcName == null) {
            if (pendingShare.isNotEmpty()) status.text = "Pair with your PC and the shared files will be sent."
            return
        }
        if (receiver == null) receiver = Receiver().also { it.start() }
        val share = pendingShare
        pendingShare = emptyList()
        send(share)
    }

    private fun render() {
        val pc = link.pcName
        findViewById<TextView>(R.id.heading).text = if (pc == null) "Pair with your PC" else "Paired with $pc"
        findViewById<View>(R.id.pairing).visibility = if (pc == null) View.VISIBLE else View.GONE
        findViewById<View>(R.id.paired).visibility = if (pc == null) View.GONE else View.VISIBLE
        findViewById<View>(R.id.pair).isEnabled = !pairing
        // Android may freeze the app when the screen turns off, which would cut a transfer short.
        if (sending > 0) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    }

    private fun show(text: String) = runOnUiThread { status.text = text }

    // Problems always show. "Connected" must not hide the result of something the user just did.
    private fun showConnection(text: String, problem: Boolean) = runOnUiThread {
        if (sending == 0 && (problem || status.text.isEmpty() || status.text.toString() == connectionNote)) {
            connectionNote = text
            status.text = text
        }
    }

    private fun pair() {
        if (!allowed()) return requestPermissions(arrayOf(LOCAL_NETWORK), 0)
        val code = findViewById<EditText>(R.id.code)
        val address = findViewById<EditText>(R.id.address)
        val typedCode = code.text.toString()
        val typedAddress = address.text.toString()
        pairing = true
        status.text = "Pairing…"
        render()
        thread {
            val error = try { link.pair(typedCode, typedAddress); null } catch (e: LinkException) { e.message }
            runOnUiThread {
                pairing = false
                status.text = error ?: ""
                if (error == null) {
                    code.text.clear()
                    if (!isFinishing) startWork()
                }
                render()
            }
        }
    }

    private fun confirmUnpair() {
        AlertDialog.Builder(this)
            .setMessage("Unpair from ${link.pcName}? You will need a new code to connect again. Choose Unpair on the PC too.")
            .setPositiveButton("Unpair") { _, _ ->
                receiver?.stop()
                receiver = null
                link.unpair()
                status.text = ""
                render()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun sharedFiles(intent: Intent): List<Uri> {
        @Suppress("DEPRECATION") // the typed versions need Android 13
        val uris = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))
            Intent.ACTION_SEND_MULTIPLE -> intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
            else -> return emptyList()
        }
        // Only content:// links. A file:// link from another app could point at this app's own private files.
        val safe = uris.filter { it.scheme == "content" }
        if (safe.isEmpty()) status.text = "Only files and photos can be sent."
        return safe
    }

    private fun send(files: List<Uri>) {
        if (files.isEmpty()) return
        sending++
        render()
        thread {
            var sent = 0
            val result = try {
                link.connect().use { pc ->
                    for (uri in files) {
                        val (name, size) = describe(uri)
                        contentResolver.openInputStream(uri).use { source ->
                            pc.send(name, size, source ?: throw LinkException("Couldn't open $name."), progress("Sending", name, size))
                        }
                        sent++
                    }
                }
                if (sent == 1) "Sent 1 file" else "Sent $sent files"
            } catch (e: LinkException) {
                e.message!!
            } catch (_: IOException) {
                "The connection dropped. Sent $sent of ${files.size}."
            } catch (_: RuntimeException) { // thrown by the app that shared the file, for example when access has expired
                "Couldn't read a file. Sent $sent of ${files.size}."
            }
            runOnUiThread {
                sending--
                status.text = result
                render()
            }
        }
    }

    private fun describe(uri: Uri): Pair<String, Long> {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
            if (it.moveToFirst()) {
                val name = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val size = it.getColumnIndex(OpenableColumns.SIZE)
                return Pair(
                    (if (name >= 0) it.getString(name) else null)?.takeLast(200) ?: "file",
                    if (size >= 0 && !it.isNull(size)) it.getLong(size) else -1,
                )
            }
        }
        return Pair("file", -1)
    }

    private fun progress(verb: String, name: String, size: Long): (Long) -> Unit {
        var next = 0L
        return { done ->
            val now = SystemClock.elapsedRealtime()
            if (now >= next) {
                next = now + 200
                show(if (size > 0) "$verb $name (${(done * 100 / size).coerceAtMost(100)}%)" else "$verb $name")
            }
        }
    }

    /** Collects files from the PC while this screen is open. */
    private inner class Receiver {
        @Volatile private var stopped = false
        @Volatile private var connection: Connection? = null

        fun start() = thread {
            while (!stopped) {
                try {
                    link.connect().use { pc ->
                        connection = pc
                        if (!stopped) showConnection("Connected", problem = false)
                        while (!stopped) pc.fetch(::save)
                    }
                } catch (e: IOException) {
                    if (stopped) return@thread
                    showConnection((e as? LinkException)?.message ?: "Connection lost. Trying again…", problem = true)
                    SystemClock.sleep(3_000)
                }
            }
        }

        fun stop() {
            stopped = true
            thread { connection?.close() } // closing a TLS socket uses the network, which isn't allowed on the UI thread
        }
    }

    // Android's media store handles name clashes and keeps the file inside Downloads/fonelink. No storage permission needed.
    private fun save(untrustedName: String, size: Long, body: (java.io.OutputStream, (Long) -> Unit) -> Unit) {
        val name = untrustedName.substringAfterLast('/').substringAfterLast('\\')
            .filterNot { it.isISOControl() || it.category == CharCategory.FORMAT }.trim().trimStart('.').takeLast(150).ifEmpty { "file" }
        val type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase())
        val item = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, type ?: "application/octet-stream")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/fonelink")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }) ?: throw IOException("Couldn't create the file")
        try {
            (contentResolver.openOutputStream(item) ?: throw IOException("Couldn't open the file")).use { body(it, progress("Receiving", name, size)) }
            contentResolver.update(item, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
        } catch (e: Throwable) {
            contentResolver.delete(item, null, null)
            throw e
        }
        show("Received $name")
    }
}
