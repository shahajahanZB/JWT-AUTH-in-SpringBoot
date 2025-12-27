package com.example.authdemo.jwt;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        // 1️⃣ Read Authorization header
        String authHeader = request.getHeader("Authorization");

        // 2️⃣ Check header format
        if (authHeader != null && authHeader.startsWith("Bearer ")) {

            // 3️⃣ Extract token
            String token = authHeader.substring(7);

            // 4️⃣ Validate token
            if (JwtUtil.isTokenValid(token)) {

                // 5️⃣ Extract username from token
                String username = JwtUtil.extractUsername(token);

                // 6️⃣ Create Authentication object
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(
                                username,
                                null,
                                Collections.emptyList()
                        );

                authentication.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // this line is the soul of the security auth
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        }

        // 8️⃣ Continue request flow
        filterChain.doFilter(request, response);
    }
}
