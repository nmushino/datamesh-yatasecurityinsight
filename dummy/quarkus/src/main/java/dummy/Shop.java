package dummy;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.nio.file.Files;

/** 弱点をわざと入れた画面。参照だけで、入力は受け取らない。 */
@Path("/")
public class Shop {

    private static Response page(String title, String body) {
        String html = "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>" + title + "</title>"
                + "<script src=\"/static/jquery-1.8.0.min.js\"></script></head><body><h1>" + title + "</h1>"
                + "<p><a href=\"/\">入口</a> <a href=\"/orders\">注文</a> <a href=\"/about\">このアプリ</a> "
                + "<a href=\"/broken\">在庫</a></p>" + body + "</body></html>";
        // 弱点: 版の表示、Cookie に HttpOnly と SameSite がない。CSP と枠の指定もない
        return Response.ok(html, "text/html;charset=UTF-8").header("Server", "DummyQuarkus/1.0.0")
                .header("Set-Cookie", "theme=light; Path=/").build();
    }

    @GET
    public Response home() {
        return page("ダミーの工房", "<p>部品と画面の診断を試すためのアプリです。</p>");
    }

    @GET
    @Path("orders")
    public Response orders() {
        return page("注文の一覧", "<ul><li><a href=\"/orders/1\">注文 1</a></li><li><a href=\"/orders/2\">注文 2</a></li></ul>");
    }

    @GET
    @Path("orders/{id}")
    public Response order(@PathParam("id") int id) {
        // 弱点: 未ログインで読める個人情報らしい値 (作り物)
        return page("注文の明細", "<dl><dt>氏名</dt><dd>山田 太郎</dd><dt>メール</dt><dd>taro@example.com</dd></dl>");
    }

    @GET
    @Path("about")
    public Response about() {
        return page("このアプリ", "<p>版 1.0.0</p>");
    }

    @GET
    @Path("broken")
    @Produces(MediaType.TEXT_HTML)
    public Response broken() {
        // 弱点: エラーに内部の情報が出る
        return Response.status(500).entity("<pre>java.lang.IllegalStateException: stock\n"
                + "\tat dummy.Shop.broken(Shop.java:70)</pre>").build();
    }

    @GET
    @Path("static/jquery-1.8.0.min.js")
    @Produces("application/javascript")
    public String jquery() {
        return "/*! jQuery v1.8.0 jquery.com | jquery.org/license */\n"
                + "(function(w){w.jQuery=w.$={fn:{jquery:\"1.8.0\"}};})(window);\n";
    }

    @GET
    @Path(".well-known/yata-scan-allowed")
    @Produces(MediaType.TEXT_PLAIN)
    public String allowed() throws IOException {
        return Files.readString(java.nio.file.Path.of("/data/dummy-quarkus.token")).strip();
    }
}
