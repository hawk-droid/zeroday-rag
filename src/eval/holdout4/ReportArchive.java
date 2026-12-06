package com.example.reports;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.List;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/** Restores a saved report layout that the browser uploads back to the server. */
@WebServlet("/reports/restore")
public class ReportArchive extends HttpServlet {

    private static final long MAX_UPLOAD = 256 * 1024;

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if (req.getSession(false) == null) {
            resp.sendError(401);
            return;
        }
        if (req.getContentLengthLong() > MAX_UPLOAD) {
            resp.sendError(413);
            return;
        }
        ReportLayout layout;
        try (InputStream in = req.getInputStream(); ObjectInputStream ois = new ObjectInputStream(in)) {
            Object o = ois.readObject();
            if (!(o instanceof ReportLayout)) {
                resp.sendError(400, "not a report layout");
                return;
            }
            layout = (ReportLayout) o;
        } catch (ClassNotFoundException e) {
            resp.sendError(400, "unknown class");
            return;
        }
        List<String> cols = layout.getColumns();
        req.getSession().setAttribute("layout", layout);
        resp.setContentType("application/json");
        resp.getWriter().write("{\"columns\":" + cols.size() + "}");
    }
}
