package com.example.crm;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;

public class CustomerDao {

    private final DataSource ds;

    public CustomerDao(DataSource ds) {
        this.ds = ds;
    }

    public Customer findById(long id) throws SQLException {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT id, name, email, city FROM customers WHERE id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? map(rs) : null;
            }
        }
    }

    public List<Customer> findByCity(String city, int limit) throws SQLException {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "SELECT id, name, email, city FROM customers WHERE city = ? ORDER BY name LIMIT ?")) {
            ps.setString(1, city);
            ps.setInt(2, Math.min(limit, 100));
            return list(ps.executeQuery());
        }
    }

    /** Free-text search used by the support dashboard search box. */
    public List<Customer> search(String term, String sortColumn) throws SQLException {
        String col = sortColumn == null ? "name" : sortColumn;
        String sql = "SELECT id, name, email, city FROM customers WHERE name LIKE '%" + term
                + "%' OR email LIKE '%" + term + "%' ORDER BY " + col;
        try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
            return list(st.executeQuery(sql));
        }
    }

    public void updateEmail(long id, String email) throws SQLException {
        if (email == null || !email.matches("[^@\\s]+@[^@\\s]+\\.[a-z]{2,}")) {
            throw new IllegalArgumentException("invalid email");
        }
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement("UPDATE customers SET email = ? WHERE id = ?")) {
            ps.setString(1, email);
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    private static List<Customer> list(ResultSet rs) throws SQLException {
        List<Customer> out = new ArrayList<>();
        try (rs) {
            while (rs.next()) {
                out.add(map(rs));
            }
        }
        return out;
    }

    private static Customer map(ResultSet rs) throws SQLException {
        return new Customer(rs.getLong("id"), rs.getString("name"), rs.getString("email"), rs.getString("city"));
    }
}
