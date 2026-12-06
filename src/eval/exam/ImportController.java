package com.example.catalog;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

@RestController
@RequestMapping("/api/catalog")
public class ImportController {

    private final ProductRepository products;

    public ImportController(ProductRepository products) {
        this.products = products;
    }

    @PostMapping("/import")
    @PreAuthorize("hasRole('EDITOR')")
    public ResponseEntity<ImportResult> importFeed(@RequestParam("feed") MultipartFile feed) throws Exception {
        if (feed.isEmpty() || feed.getSize() > 10_000_000) {
            return ResponseEntity.badRequest().build();
        }
        List<Product> parsed;
        try (InputStream in = feed.getInputStream()) {
            parsed = parse(in);
        }
        int saved = 0;
        for (Product p : parsed) {
            if (p.getSku().matches("[A-Z0-9-]{3,32}") && p.getPrice() >= 0) {
                products.save(p);
                saved++;
            }
        }
        return ResponseEntity.ok(new ImportResult(parsed.size(), saved));
    }

    private List<Product> parse(InputStream in) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document doc = builder.parse(in);
        NodeList items = doc.getElementsByTagName("product");
        List<Product> out = new ArrayList<>();
        for (int i = 0; i < items.getLength(); i++) {
            Element e = (Element) items.item(i);
            Product p = new Product();
            p.setSku(text(e, "sku"));
            p.setName(text(e, "name"));
            p.setDescription(text(e, "description"));
            p.setPrice(Double.parseDouble(text(e, "price")));
            out.add(p);
        }
        return out;
    }

    private static String text(Element parent, String tag) {
        NodeList nl = parent.getElementsByTagName(tag);
        return nl.getLength() == 0 ? "" : nl.item(0).getTextContent().trim();
    }

    public record ImportResult(int received, int saved) {}
}
