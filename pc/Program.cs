using System.Net;
using System.Net.Sockets;

namespace Fonelink;

static class Program
{
    [STAThread]
    static void Main()
    {
        // FONELINK_DEV=1 listens on this PC only and keeps separate keys and folders, for testing with an emulator.
        bool dev = Environment.GetEnvironmentVariable("FONELINK_DEV") == "1";
        var id = dev ? "fonelink-dev" : "fonelink";

        using var single = new Mutex(true, $@"Local\{id}", out bool first);
        ApplicationConfiguration.Initialize();
        Application.SetColorMode(SystemColorMode.System);
        if (!first)
        {
            MessageBox.Show("fonelink is already running. Look for it next to the clock.", "fonelink");
            return;
        }

        var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), id);
        var received = dev
            ? Path.Combine(data, "received")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "fonelink");
        try
        {
            var inbox = new Inbox(received);
            using var server = new Server(new Identity(data, id), inbox, dev ? IPAddress.Loopback : IPAddress.Any);
            Application.Run(new MainForm(server, inbox));
        }
        catch (SocketException e)
        {
            MessageBox.Show($"fonelink couldn't listen on port {Server.DefaultPort}: {e.Message}", "fonelink");
        }
    }
}
