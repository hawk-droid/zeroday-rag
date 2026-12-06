package com.example.shop;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;

public class CouponService {
    private final DataSource ds;
    private final SecureRandom rnd = new SecureRandom();

    public CouponService(DataSource ds) {
        this.ds = ds;
    }

    public String issue(long customerId) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            sb.append("ABCDEFGHJKLMNPQRSTUVWXYZ23456789".charAt(rnd.nextInt(32)));
        }
        return sb.toString();
    }

    public int redeem(String code, long customerId) throws SQLException {
        String normalized = code.trim().toUpperCase();
        try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery(
                    "SELECT id, percent FROM coupons WHERE code = '" + normalized + "' AND redeemed = 0");
            if (!rs.next()) {
                return 0;
            }
            int percent = rs.getInt("percent");
            st.executeUpdate("UPDATE coupons SET redeemed = 1, customer_id = " + customerId
                    + " WHERE id = " + rs.getLong("id"));
            return percent;
        }
    }
}
