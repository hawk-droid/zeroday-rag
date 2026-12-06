package com.example.shop;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;

public class ProductSearchClean {

    private static final Map<String, String> SORT_COLUMNS = Map.of(
            "name", "p.name",
            "price", "p.price_cents",
            "newest", "p.created_at");

    private final DataSource ds;

    public ProductSearchClean(DataSource ds) {
        this.ds = ds;
    }

    public List<String> search(String term, String sort, boolean desc, int page) throws SQLException {
        String column = SORT_COLUMNS.getOrDefault(sort, "p.name");
        String direction = desc ? "DESC" : "ASC";
        int offset = Math.max(0, page - 1) * 20;
        String sql = "SELECT p.name FROM products p WHERE p.name LIKE ? AND p.active = 1 ORDER BY "
                + column + " " + direction + " LIMIT 20 OFFSET ?";
        List<String> out = new ArrayList<>();
        try (Connection c = ds.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, "%" + term + "%");
            ps.setInt(2, offset);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getString(1));
                }
            }
        }
        return out;
    }
}
