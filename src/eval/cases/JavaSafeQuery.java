import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Set;

public class ProductDao {
    private static final Set<String> SORTABLE = Set.of("name", "price", "created_at");
    private final Connection conn;

    public ProductDao(Connection conn) { this.conn = conn; }

    public ResultSet search(String term, String sort) throws SQLException {
        String column = SORTABLE.contains(sort) ? sort : "name";
        PreparedStatement ps = conn.prepareStatement(
            "SELECT id, name, price FROM products WHERE name LIKE ? ORDER BY " + column);
        ps.setString(1, "%" + term + "%");
        return ps.executeQuery();
    }
}
