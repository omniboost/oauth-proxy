package providers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSquareSetsExpiryFromExpiresAt(t *testing.T) {
	expiresAt := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"access","token_type":"bearer","expires_at":"` + expiresAt.Format(time.RFC3339) + `","merchant_id":"M1","refresh_token":"refresh","short_lived":false}`))
	}))
	defer srv.Close()

	square := NewSquare().WithName("square").WithTokenURL(srv.URL)
	params := TokenRequestParams{ClientID: "id", ClientSecret: "secret", Code: "code", RefreshToken: "refresh"}

	token, err := square.Exchange(context.Background(), params)
	if err != nil {
		t.Fatal(err)
	}
	if !token.Expiry.Equal(expiresAt) {
		t.Errorf("exchange: expected expiry %s, got %s", expiresAt, token.Expiry)
	}

	token, err = square.TokenSourceAuthorizationCode(context.Background(), params).Token()
	if err != nil {
		t.Fatal(err)
	}
	if !token.Expiry.Equal(expiresAt) {
		t.Errorf("refresh: expected expiry %s, got %s", expiresAt, token.Expiry)
	}
}
