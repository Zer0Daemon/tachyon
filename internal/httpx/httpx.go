package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/cookiejar"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Options struct {
	Timeout         time.Duration
	FollowRedirects bool
	InsecureTLS     bool
	Proxy           string

	UserAgent string
	Headers   map[string]string

	// MaxBodyBytes bounds memory usage for evidence capture.
	MaxBodyBytes int64

	// RateLimitRPS: global token bucket rate (0 disables).
	RateLimitRPS float64

	// MaxRequests: total request budget for this client (0 disables).
	MaxRequests int64

	ForceIPv4      bool
	ForceIPv6      bool
	DisableCookies bool
}

type Client struct {
	httpClient *http.Client
	maxBody    int64
	rl         *rateLimiter
	budget     *requestBudget
	userAgent  string
	headers    map[string]string
}

func New(opts Options) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1 << 20 // 1 MiB
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opts.InsecureTLS}, // intentional option
	}

	if opts.Proxy != "" {
		pu, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(pu)
	}

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
	}
	if !opts.DisableCookies {
		jar, err := cookiejar.New(nil)
		if err == nil {
			client.Jar = jar
		}
	}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	// Network family preference
	if opts.ForceIPv4 || opts.ForceIPv6 {
		network := "tcp"
		if opts.ForceIPv4 {
			network = "tcp4"
		} else if opts.ForceIPv6 {
			network = "tcp6"
		}
		transport.DialContext = (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
		baseDial := transport.DialContext
		transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return baseDial(ctx, network, addr)
		}
	}

	c := &Client{
		httpClient: client,
		maxBody:    opts.MaxBodyBytes,
		userAgent:  opts.UserAgent,
		headers:    opts.Headers,
	}
	if c.userAgent == "" {
		c.userAgent = "TachyonScanner/1.0"
	}
	if c.headers == nil {
		c.headers = map[string]string{}
	}
	if opts.RateLimitRPS > 0 {
		c.rl = newRateLimiter(opts.RateLimitRPS)
	}
	if opts.MaxRequests > 0 {
		c.budget = newRequestBudget(opts.MaxRequests)
	}
	return c, nil
}

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

func (c *Client) Do(ctx context.Context, req *http.Request) (*Response, error) {
	if req == nil {
		return nil, errors.New("nil request")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req = req.WithContext(ctx)

	// Apply default headers.
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	for k, v := range c.headers {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
	}

	if c.rl != nil {
		if err := c.rl.Wait(ctx); err != nil {
			return nil, err
		}
	}
	if c.budget != nil {
		if err := c.budget.Take(ctx); err != nil {
			return nil, err
		}
	}

	rsp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer rsp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(rsp.Body, c.maxBody))
	return &Response{
		StatusCode: rsp.StatusCode,
		Header:     cloneHeader(rsp.Header),
		Body:       body,
	}, nil
}

func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, errors.New("empty url")
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req)
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vv := range h {
		cp := make([]string, len(vv))
		copy(cp, vv)
		out[k] = cp
	}
	return out
}

