package com.example.procurement.web;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import javax.servlet.ServletException;
import javax.servlet.annotation.MultipartConfig;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.Part;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import com.example.procurement.catalog.CatalogService;
import com.example.procurement.catalog.SupplierItem;

/** Suppliers upload their price list as XML; each <item> becomes a catalog entry. */
@WebServlet("/supplier/feed")
@MultipartConfig(maxFileSize = 2 * 1024 * 1024)
public class SupplierFeedImport extends HttpServlet {

    private final CatalogService catalog = new CatalogService();

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String supplierId = (String) req.getSession().getAttribute("supplierId");
        if (supplierId == null) {
            resp.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        Part feed = req.getPart("feed");
        if (feed == null || !"text/xml".equals(feed.getContentType())) {
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST, "XML feed required");
            return;
        }
        try (InputStream in = feed.getInputStream()) {
            List<SupplierItem> items = parseFeed(in);
            int stored = catalog.replaceItems(supplierId, items);
            resp.setContentType("text/plain");
            resp.getWriter().println("imported " + stored + " items");
        } catch (SAXException | ParserConfigurationException e) {
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST, "invalid feed: " + e.getMessage());
        }
    }

    static List<SupplierItem> parseFeed(InputStream in) throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setXIncludeAware(false);
        dbf.setValidating(false);
        DocumentBuilder builder = dbf.newDocumentBuilder();
        Document doc = builder.parse(in);

        List<SupplierItem> items = new ArrayList<>();
        NodeList nodes = doc.getElementsByTagName("item");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element e = (Element) nodes.item(i);
            String sku = e.getAttribute("sku");
            String name = e.getElementsByTagName("name").item(0).getTextContent();
            String price = e.getElementsByTagName("price").item(0).getTextContent();
            items.add(new SupplierItem(sku, name, new java.math.BigDecimal(price.trim())));
        }
        return items;
    }
}
