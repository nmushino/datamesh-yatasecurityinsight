package io.quarkusdroneshop.yata.infrastructure.web;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.format.DateTimeParseException;
import java.util.Map;
import java.util.Set;
import java.util.regex.PatternSyntaxException;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;
import org.jboss.resteasy.reactive.server.ServerRequestFilter;

/**
 * 変更の操作には X-Yata の見出しを求める。ログインは Cookie なので、他のサイトからの操作を防ぐため
 * (他のサイトの画面は、許可なしにこの見出しを付けられない)。
 */
public class Guard {

    @ServerRequestFilter
    public Response csrf(ContainerRequestContext request) {
        return Set.of("GET", "HEAD", "OPTIONS").contains(request.getMethod())
                || "1".equals(request.getHeaderString("X-Yata")) ? null : error(403, "この操作は受け付けません");
    }

    @ServerExceptionMapper
    public Response invalid(IllegalArgumentException e) {
        return error(400, e instanceof PatternSyntaxException ? "正規表現が不正です" : e.getMessage());
    }

    @ServerExceptionMapper
    public Response date(DateTimeParseException e) {
        return error(400, "日時の形が違います");
    }

    @ServerExceptionMapper
    public Response web(WebApplicationException e) {
        int status = e.getResponse().getStatus();
        return error(status, "REAUTH".equals(e.getMessage()) ? "ログインしてから時間がたちました。ログアウトして、ログインし直してから操作してください"
                : status == 403 ? "権限がありません" : status == 404 ? "見つかりません" : e.getMessage());
    }

    private static Response error(int status, String message) {
        return Response.status(status).type(MediaType.APPLICATION_JSON_TYPE)
                .entity(Map.of("message", String.valueOf(message))).build();
    }
}
