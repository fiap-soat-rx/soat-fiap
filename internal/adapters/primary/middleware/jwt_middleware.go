package middleware

import (
	"context"
	"net/http"
	"strings"
)

type ContextKey string

const (
	ContextKeyClienteID ContextKey = "clienteID"
)

func JwtAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			next.ServeHTTP(w, r)
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			http.Error(w, "Token JWT mal formatado", http.StatusUnauthorized)
			return
		}
		token := parts[1]

		if strings.HasPrefix(token, "mock-cpf-") && len(token) > 9 {
			cpf := strings.TrimPrefix(token, "mock-cpf-")
			ctx := context.WithValue(r.Context(), ContextKeyClienteID, cpf)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		
		http.Error(w, "Token JWT inválido", http.StatusUnauthorized)
	})
}
