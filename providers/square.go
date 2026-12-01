package providers

import (
	"context"
	"time"

	"golang.org/x/oauth2"
)

type Square struct {
	name      string
	authURL   string
	tokenURL  string
	revokeURL string
}

func NewSquare() *Square {
	return &Square{}
}

func (l Square) WithName(name string) Square {
	l.name = name
	return l
}

func (l Square) WithAuthURL(u string) Square {
	l.authURL = u
	return l
}

func (l Square) WithTokenURL(u string) Square {
	l.tokenURL = u
	return l
}

func (v Square) WithRevokeURL(u string) Square {
	v.revokeURL = u
	return v
}

func (l Square) Name() string {
	return l.name
}

func (l Square) Route() string {
	return "/" + l.name + "/oauth2/token"
}

func (l Square) oauthConfig() *oauth2.Config {
	return &oauth2.Config{
		RedirectURL:  "",
		ClientID:     "",
		ClientSecret: "",
		Scopes:       []string{},
		Endpoint: oauth2.Endpoint{
			AuthURL:  l.authURL,
			TokenURL: l.tokenURL,
		},
	}
}

func (l Square) Exchange(ctx context.Context, params TokenRequestParams, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	config := l.oauthConfig()
	config.ClientID = params.ClientID
	config.ClientSecret = params.ClientSecret
	config.RedirectURL = params.RedirectURL
	token, err := config.Exchange(ctx, params.Code, opts...)
	if err != nil {
		return token, err
	}
	return squareTokenWithExpiry(token), nil
}

func (l Square) TokenSourceAuthorizationCode(ctx context.Context, params TokenRequestParams) oauth2.TokenSource {
	config := l.oauthConfig()
	config.ClientID = params.ClientID
	config.ClientSecret = params.ClientSecret
	config.RedirectURL = params.RedirectURL
	token := &oauth2.Token{
		RefreshToken: params.RefreshToken,
	}
	return SquareTokenSource{config.TokenSource(ctx, token)}
}

// SquareTokenSource sets the expiry of the tokens Square returns: see
// squareTokenWithExpiry.
type SquareTokenSource struct {
	ts oauth2.TokenSource
}

func (s SquareTokenSource) Token() (*oauth2.Token, error) {
	token, err := s.ts.Token()
	if err != nil {
		return token, err
	}
	return squareTokenWithExpiry(token), nil
}

// Square doesn't return expires_in, only expires_at (RFC 3339). oauth2 only
// reads expires_in, so without this the expiry stays zero and the token is
// considered valid forever: it would never be refreshed.
func squareTokenWithExpiry(token *oauth2.Token) *oauth2.Token {
	if !token.Expiry.IsZero() {
		return token
	}

	expiresAt, ok := token.Extra("expires_at").(string)
	if !ok {
		return token
	}

	expiry, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return token
	}

	token.Expiry = expiry
	return token
}
