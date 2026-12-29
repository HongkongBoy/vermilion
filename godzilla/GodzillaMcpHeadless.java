import core.mcp.McpHttpServer;

public class GodzillaMcpHeadless {
    public static void main(String[] args) throws Exception {
        McpHttpServer.autoStart();
        if (!McpHttpServer.isRunning()) {
            System.err.println("Godzilla MCP server failed to start");
            System.exit(1);
        }
        System.out.println("Godzilla MCP server started on port " + McpHttpServer.getPort());
        Object lock = new Object();
        synchronized (lock) { lock.wait(); }
    }
}
