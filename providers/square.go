package providers

import (
	"context"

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
	return config.Exchange(ctx, params.Code, opts...)
}

func (l Square) TokenSourceAuthorizationCode(ctx context.Context, params TokenRequestParams) oauth2.TokenSource {
	config := l.oauthConfig()
	config.ClientID = params.ClientID
	config.ClientSecret = params.ClientSecret
	config.RedirectURL = params.RedirectURL
	token := &oauth2.Token{
		RefreshToken: params.RefreshToken,
	}
	return config.TokenSource(ctx, token)
}
