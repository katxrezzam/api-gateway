package com.bootcamp.apigateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.util.List;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Valida el JWT emitido por auth-service en cada request, antes de rutear al servicio de
 * destino (D-Fase3: "flujo de autenticacion... validacion en el gateway"). Alcance actual:
 * autenticacion en el perimetro (¿traes un token valido?), no autorizacion fina por dueño de
 * recurso - eso se decidio dejarlo para una mejora posterior (ver PLAN-DE-ACCION.md).
 *
 * <p>Firma HMAC-SHA256 con el mismo secreto compartido que auth-service (bootcamp-config-repo,
 * auth.jwt.secret) - valida la firma localmente, sin llamar de vuelta a auth-service por cada
 * request (evita un round-trip extra en el camino critico de toda la API).
 *
 * <p>Si el token es valido, reenvia customerId/username/role como headers (X-Customer-Id,
 * X-Username, X-Role) para que los servicios downstream los puedan usar mas adelante sin volver
 * a decodificar el JWT - no se usan todavia (autorizacion fina pendiente), pero dejarlo armado
 * ahora es barato.
 *
 * <p>{@code /customers/**} tambien queda publico junto con {@code /auth/**}: es el alta/consulta
 * de clientes (onboarding), y hay que poder crear un cliente ANTES de poder registrarle
 * credenciales - si quedara detras del JWT no habria forma de arrancar el flujo (descubierto en
 * la validacion end-to-end de Fase III, ver PLAN-DE-ACCION.md). {@code /wallets/**} tambien
 * queda publico: un monedero Yanki no exige ser cliente del banco (D8), asi que su dueño no
 * necesariamente tiene (ni puede tener) credenciales en auth-service. El resto de los servicios
 * de producto (cuentas, tarjetas, creditos, reportes) sigue exigiendo JWT sin excepcion.
 */
@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);
    private static final List<String> PUBLIC_EXACT_PATHS = List.of("/auth/register", "/auth/login");
    private static final List<String> PUBLIC_PATH_PREFIXES = List.of("/customers", "/wallets");

    private final SecretKey key;

    public JwtAuthenticationFilter(@Value("${auth.jwt.secret}") String secret) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (isPublic(path)) {
            return chain.filter(exchange);
        }

        String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return unauthorized(exchange, "Falta el header Authorization: Bearer <token>");
        }

        String token = authHeader.substring("Bearer ".length());
        try {
            Claims claims = Jwts.parser().verifyWith(key).build()
                    .parseSignedClaims(token).getPayload();
            ServerHttpRequest mutatedRequest = exchange.getRequest().mutate()
                    .header("X-Customer-Id", claims.get("customerId", String.class))
                    .header("X-Username", claims.getSubject())
                    .header("X-Role", claims.get("role", String.class))
                    .build();
            return chain.filter(exchange.mutate().request(mutatedRequest).build());
        } catch (JwtException | IllegalArgumentException ex) {
            log.warn("JWT invalido en {}: {}", path, ex.getMessage());
            return unauthorized(exchange, "Token invalido o expirado");
        }
    }

    @Override
    public int getOrder() {
        // negativo: corre antes del filtro de ruteo (NettyRoutingFilter, LOWEST_PRECEDENCE)
        return -1;
    }

    private boolean isPublic(String path) {
        if (PUBLIC_EXACT_PATHS.contains(path)) {
            return true;
        }
        return PUBLIC_PATH_PREFIXES.stream()
                .anyMatch(prefix -> path.equals(prefix) || path.startsWith(prefix + "/"));
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String message) {
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        exchange.getResponse().getHeaders()
                .add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        String body = "{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"" + message + "\"}";
        DataBuffer buffer = exchange.getResponse().bufferFactory()
                .wrap(body.getBytes(StandardCharsets.UTF_8));
        return exchange.getResponse().writeWith(Mono.just(buffer));
    }
}
