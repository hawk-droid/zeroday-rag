import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class OrderDao {
    private final Connection conn;

    public OrderDao(Connection conn) { this.conn = conn; }

    public ResultSet findByCustomer(String customerId, String sortColumn) throws SQLException {
        Statement st = conn.createStatement();
        String q = "SELECT id, total FROM orders WHERE customer_id = '" + customerId
                 + "' ORDER BY " + sortColumn;
        return st.executeQuery(q);
    }
}
