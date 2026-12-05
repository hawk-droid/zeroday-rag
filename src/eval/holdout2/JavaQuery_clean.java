import java.sql.*;

public class AccountDao {
    private final Connection conn;
    public AccountDao(Connection c) { this.conn = c; }

    public boolean exists(String email) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM accounts WHERE email = ?")) {
            ps.setString(1, email);
            try (ResultSet rs = ps.executeQuery()) { return rs.next(); }
        }
    }
}
