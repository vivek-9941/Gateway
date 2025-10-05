package org.vivek.m5cs.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class JwtGlobalFilter implements GlobalFilter, Ordered {

    private static final Logger logger = LoggerFactory.getLogger(JwtGlobalFilter.class);

    @Autowired
    private JwtService jwtService;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        var request = exchange.getRequest();
        logger.info(">>> JwtGlobalFilter invoked for request: {}", request.getURI());

        // Step 1: Skip filtering for public paths (example: /auth/login or /public/**)
        String path = request.getURI().getPath();
        if (path.startsWith("/user") || path.startsWith("/ai")) {
            logger.info(">>> Skipping JWT check for public endpoint: {}", path);
            return chain.filter(exchange);
        }

        // Step 2: Get Authorization header
        HttpHeaders headers = request.getHeaders();
        String authHeader = headers.getFirst(HttpHeaders.AUTHORIZATION);

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            logger.warn(">>> Missing or invalid Authorization header");
            return handleUnauthorized(exchange);
        }

        String token = authHeader.substring(7); // Remove "Bearer "

        try {
            // Step 3: Validate JWT
            if (jwtService.validateToken(token)) {
                logger.info(">>> JWT validation successful");
                return chain.filter(exchange);
            } else {
                logger.warn(">>> JWT validation failed");
                return handleUnauthorized(exchange);
            }
        } catch (Exception e) {
            logger.error(">>> JWT validation error: {}", e.getMessage());
            return handleUnauthorized(exchange);
        }
    }

    @Override
    public int getOrder() {
        return -1;  // Run early
    }

    // Helper method for unauthorized responses
    private Mono<Void> handleUnauthorized(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        return response.setComplete();
    }
}
