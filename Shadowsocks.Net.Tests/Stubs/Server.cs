namespace Shadowsocks.Model
{
    // Minimal stand-in for the app's Server model (which depends on WinForms) so that the
    // linked PluginPolicy.cs can be tested on any OS. Field names match the real class.
    public class Server
    {
        public string server = "";
        public int server_port;
        public string plugin = "";
        public string plugin_opts = "";
        public string plugin_args = "";
    }
}
