import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * GodzillaMcpPrepare 为每个安装准备 Godzilla MCP 的本地设置。
 *
 * 用法：java -cp "godzilla_4.01-mcp-v2.jar;." GodzillaMcpPrepare data.db mcp.token mcp.port
 *
 * 行为：
 *  - data.db 中已有非空 mcp_server_token 时保持不变（兼容已有部署），并同步写入 mcp.token；
 *  - 没有 token 时优先读取 mcp.token，再没有就生成一个随机 token（gz_ + 32 位十六进制）；
 *  - 始终启用 MCP，端口保留已有值，缺省为 9527，并写入 mcp.port 供启动脚本读取。
 * 不会读取或输出任何其他设置（包括 AI 配置）。
 */
public final class GodzillaMcpPrepare {
    private static final int DEFAULT_PORT = 9527;

    private GodzillaMcpPrepare() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: GodzillaMcpPrepare <data.db> <token-file> <port-file>");
            System.exit(2);
        }
        Path dbPath = Paths.get(args[0]).toAbsolutePath();
        Path tokenPath = Paths.get(args[1]).toAbsolutePath();
        Path portPath = Paths.get(args[2]).toAbsolutePath();

        Class.forName("org.sqlite.JDBC");
        String token;
        String port;
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbPath.toString())) {
            conn.setAutoCommit(false);
            try {
                String existingToken = getSetting(conn, "mcp_server_token");
                token = existingToken == null ? "" : existingToken.trim();
                if (token.isEmpty() && Files.isRegularFile(tokenPath)) {
                    token = new String(Files.readAllBytes(tokenPath), StandardCharsets.UTF_8).trim();
                }
                if (token.isEmpty()) {
                    token = newToken();
                }

                String existingPort = getSetting(conn, "mcp_server_port");
                port = existingPort == null ? "" : existingPort.trim();
                if (port.isEmpty()) {
                    port = String.valueOf(DEFAULT_PORT);
                }

                putSetting(conn, "mcp_server_enabled", "true");
                putSetting(conn, "mcp_server_port", port);
                putSetting(conn, "mcp_server_token", token);
                conn.commit();
            } catch (Exception e) {
                conn.rollback();
                throw e;
            }
        }

        writeText(tokenPath, token);
        writeText(portPath, port);
        System.out.println("Godzilla MCP settings are ready.");
    }

    private static String getSetting(Connection conn, String key) throws Exception {
        try (PreparedStatement ps = conn.prepareStatement("SELECT value FROM seting WHERE key = ?")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    private static void putSetting(Connection conn, String key, String value) throws Exception {
        try (PreparedStatement ps = conn.prepareStatement("INSERT OR REPLACE INTO seting(key, value) VALUES(?, ?)")) {
            ps.setString(1, key);
            ps.setString(2, value);
            ps.executeUpdate();
        }
    }

    private static String newToken() {
        byte[] bytes = new byte[16];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder("gz_");
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static void writeText(Path path, String text) throws Exception {
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.write(path, text.getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }
}
