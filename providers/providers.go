package providers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
)

type Providers []Provider

type Provider interface {
	Name() string
	Route() string
}

type AuthorizationCodeProvider interface {
	Provider
	Exchange(context.Context, TokenRequestParams, ...oauth2.AuthCodeOption) (*oauth2.Token, error)
	TokenSourceAuthorizationCode(context.Context, TokenRequestParams) oauth2.TokenSource
}

type PasswordProvider interface {
	Provider
	TokenSourcePassword(context.Context, TokenRequestParams) oauth2.TokenSource
}

type ClientCredentialsProvider interface {
	Provider
	TokenSourceClientCredentials(context.Context, TokenRequestParams) oauth2.TokenSource
}

type RevokeProvider interface {
	Name() string
	RevokeRoute() string
	RevokeURL() string
}

func Load() Providers {
	return Providers{
		NewExactOnline().
			WithName("exactonline.nl").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "start.exactonline.nl",
			}),
		NewExactOnline().
			WithName("exactonline.be").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "start.exactonline.be",
			}),
		NewExactOnline().
			WithName("exactonline.fr").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "start.exactonline.fr",
			}),
		NewExactOnline().
			WithName("exactonline.de").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "start.exactonline.de",
			}),
		NewExactOnline().
			WithName("exactonline.es").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "start.exactonline.es",
			}),
		NewExactOnline().
			WithName("exactonline.com").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "one.exactonline.com",
			}),
		NewQuickBooks().
			WithName("quickbooks"),
		NewIzettle().
			WithName("izettle"),
		NewMinox().
			WithName("minox"),
		NewApaleo().
			WithName("apaleo"),
		NewCloudbeds().
			WithName("cloudbeds.com"),
		NewXero().
			WithName("xero.com"),
		NewLightspeed().
			WithName("lightspeed.test").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "test.lightspeedapis.com",
			}),
		NewLightspeed().
			WithName("lightspeed").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "lightspeedapis.com",
			}),
		NewLightspeedKSeries().
			WithName("lightspeed-k-series").
			WithAuthURL("https://nightswatch.ikentoo.com/oauth/authorize").
			WithTokenURL("https://nightswatch.ikentoo.com/oauth/token"),
		NewLightspeedKSeries().
			WithName("lightspeed-k-series-v2").
			WithAuthURL("https://auth.lsk-prod.app/realms/k-series/protocol/openid-connect/auth").
			WithTokenURL("https://auth.lsk-prod.app/realms/k-series/protocol/openid-connect/token"),
		NewLightspeedKSeries().
			WithName("lightspeed-k-series-v2.demo").
			WithAuthURL("https://auth.lsk-demo.app/realms/k-series/protocol/openid-connect/auth").
			WithTokenURL("https://auth.lsk-demo.app/realms/k-series/protocol/openid-connect/token"),
		NewProcountor().
			WithName("procountor"),
		NewLightspeedRetail().
			WithName("ls_retail").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "cloud.lightspeedapp.com",
			}),
		NewApicbase().
			WithName("apicbase"),
		NewBizcuit().
			WithName("tst.bizcuit").
			WithBaseURL(url.URL{
				Scheme: "https",
				Host:   "tst.bizcuit.nl",
			}),
		NewCockpit().
			WithName("cockpit"),
		NewNetSuite().
			WithName("netsuite"),
		NewAmadeus().
			WithName("amadeus"),
		NewFortnox().
			WithName("fortnox"),
		NewAsperion().
			WithName("asperion"),
		NewVismaNet().
			WithName("visma.net"),
		NewVismaOnline().
			WithName("vismaonline").
			WithAuthURL("https://identity.vismaonline.com/connect/authorize").
			WithTokenURL("https://identity.vismaonline.com/connect/token"),
		NewAdsolut().
			WithName("adsolut"),
		NewChronogolf().
			WithName("chronogolf"),
		NewDatev().
			WithName("datev").
			WithRemoteKeysetURL("https://api.datev.de/certs").
			WithIssuerURL("https://login.datev.de/openid").
			WithRevokeURL("https://api.datev.de/revoke"),
		NewDatev().
			WithName("datev-sandbox").
			WithAuthURL("https://login.datev.de/openidsandbox/authorize").
			WithTokenURL("https://sandbox-api.datev.de/token").
			WithRemoteKeysetURL("https://sandbox-api.datev.de/certs").
			WithIssuerURL("https://login.datev.de/openidsandbox").
			WithRevokeURL("https://sandbox-api.datev.de/revoke"),
		NewBookingExperts().
			WithName("bookingexperts"),
		NewMicrosoftOnline().
			WithName("microsoftonline"),
		NewMicrosoftOnline().
			WithName("microsoftonline/{tenant}"),
		NewShiji().
			WithName("shiji/{region}").
			WithTokenURL("https://{{.Region}}.api.ep.shiji.world/connect/token"),
		NewShiji().
			WithName("shiji.dev/{region}").
			WithTokenURL("https://{{.Region}}.api.uat.development.abovecloud.io/connect/token"),
		NewHIA().
			WithName("hia/{subdomain}").
			WithTokenURL("https://{{.Subdomain}}.hotelinvestorapps.com/identity/connect/token"),
		NewOpenTable().
			WithName("opentable"),
		NewMYOB().
			WithName("myob"),
		NewTripleseat().
			WithName("tripleseat"),
		NewSquare().
			WithName("square-sandbox").
			WithAuthURL("https://connect.squareupsandbox.com/oauth2/authorize").
			WithTokenURL("https://connect.squareupsandbox.com/oauth2/token").
			WithRevokeURL("https://connect.squareupsandbox.com/oauth2/revoke"),
		NewSquare().
			WithName("square").
			WithAuthURL("https://connect.squareup.com/oauth2/authorize").
			WithTokenURL("https://connect.squareup.com/oauth2/token").
			WithRevokeURL("https://connect.squareup.com/oauth2/revoke"),
	}
}

type TokenRequestParams struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
	Code         string
	RedirectURL  string
	CodeVerifier string
	GrantType    string
	Username     string
	Password     string

	Raw             map[string]json.RawMessage
	OriginalRequest *http.Request
}
