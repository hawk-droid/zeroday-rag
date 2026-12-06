package com.example.shop;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;

public class CleanOrderService {

    private static final Map<String, String> SORT = Map.of(
            "date", "created_at", "total", "total", "status", "status");

    private final DataSource ds;

    public CleanOrderService(DataSource ds) {
        this.ds = ds;
    }

    public List<Order> ordersOf(long customerId, String sort, String status) throws SQLException {
        String column = SORT.getOrDefault(sort, "created_at");
        String sql = "SELECT id, total, status, created_at FROM orders WHERE customer_id = ? AND status = ? ORDER BY "
                + column + " DESC";
        try (Connection c = ds.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, customerId);
            ps.setString(2, status == null ? "open" : status);
            List<Order> out = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new Order(rs.getLong(1), rs.getBigDecimal(2), rs.getString(3), rs.getTimestamp(4)));
                }
            }
            return out;
        }
    }

    public boolean cancel(long customerId, long orderId) throws SQLException {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "UPDATE orders SET status = 'cancelled' WHERE id = ? AND customer_id = ? AND status = 'open'")) {
            ps.setLong(1, orderId);
            ps.setLong(2, customerId);
            return ps.executeUpdate() == 1;
        }
    }
}
