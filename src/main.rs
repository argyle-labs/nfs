plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    PluginServer::named("nfs", plugin_toolkit::plugin_version!())
        .storage(nfs::NfsBackend::new("nfs"))
        .serve()
}
