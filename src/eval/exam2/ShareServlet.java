package com.example.share;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/** Lets signed-in team members download files from the shared team folder. */
@WebServlet("/share/download")
public class ShareServlet extends HttpServlet {

    private static final File SHARE_ROOT = new File("/srv/share/team");
    private static final long MAX_SIZE = 200L * 1024 * 1024;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("member") == null) {
            resp.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        String name = req.getParameter("file");
        if (name == null || name.isEmpty() || name.contains("../")) {
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST, "invalid file name");
            return;
        }
        File target = new File(SHARE_ROOT, name);
        if (!target.isFile()) {
            resp.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        if (target.length() > MAX_SIZE) {
            resp.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
            return;
        }
        resp.setContentType(guessType(target.getName()));
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + safeHeader(target.getName()) + "\"");
        resp.setContentLengthLong(target.length());
        try (InputStream in = Files.newInputStream(target.toPath()); OutputStream out = resp.getOutputStream()) {
            in.transferTo(out);
        }
        log("download " + session.getAttribute("member") + " " + target.getName());
    }

    private static String guessType(String fileName) {
        String lower = fileName.toLowerCase();
        if (lower.endsWith(".pdf")) return "application/pdf";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".txt")) return "text/plain; charset=utf-8";
        return "application/octet-stream";
    }

    private static String safeHeader(String s) {
        return s.replaceAll("[^A-Za-z0-9._-]", "_");
    }
}
