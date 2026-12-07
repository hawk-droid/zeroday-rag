package com.example.portal.web;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.Set;

import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.owasp.encoder.Encode;

import com.example.portal.auth.Accounts;

@WebServlet("/login")
public class LoginPageClean extends HttpServlet {

    private static final Set<String> NEXT_PAGES = Set.of("/home", "/orders", "/settings", "/support");

    private final Accounts accounts = new Accounts();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String user = req.getParameter("user");
        String next = req.getParameter("next");
        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<form method='post' action='/login'>");
        out.println("<input name='user' value='" + Encode.forHtmlAttribute(user == null ? "" : user) + "'>");
        out.println("<input type='password' name='password'>");
        out.println("<input type='hidden' name='next' value='" + Encode.forHtmlAttribute(next == null ? "" : next) + "'>");
        out.println("<button>Sign in</button></form>");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String user = req.getParameter("user");
        String password = req.getParameter("password");
        if (user == null || password == null || !accounts.checkPassword(user, password)) {
            resp.sendRedirect("/login?error=1");
            return;
        }
        req.changeSessionId();
        HttpSession session = req.getSession();
        session.setAttribute("user", user);

        String next = req.getParameter("next");
        resp.sendRedirect(next != null && NEXT_PAGES.contains(next) ? next : "/home");
    }
}
