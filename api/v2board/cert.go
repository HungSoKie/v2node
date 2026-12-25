package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	// The panel routes requests by User-Agent. Anything containing "unified"
	// goes to the unified API, which does not serve nodecert.
	certUserAgent = "v2node cert-sync"

	maxCertResponseSize = 1 << 20
)

// FetchNodeCertificate downloads the PEM certificate and private key the panel
// has bound to this node. Both are empty when the panel has none.
//
// It does not use the shared resty client: resty logs failed requests together
// with the full URL, and the URL carries the node token. Errors returned here
// never contain the URL, the token or any part of the response body.
func (c *Client) FetchNodeCertificate(ctx context.Context) (cert, key []byte, err error) {
	endpoint, err := url.Parse(c.APIHost)
	if err != nil {
		return nil, nil, errors.New("invalid api host")
	}
	query := endpoint.Query()
	query.Set("act", "nodecert")
	query.Set("node_type", "v2node")
	query.Set("node_id", strconv.Itoa(c.NodeId))
	query.Set("token", c.Token)
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, nil, errors.New("build certificate request failed")
	}
	req.Header.Set("User-Agent", certUserAgent)

	resp, err := c.certClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("request certificate: %w", c.withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("request certificate: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCertResponseSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read certificate response: %w", c.withoutURL(err))
	}
	if len(body) > maxCertResponseSize {
		return nil, nil, errors.New("certificate response is too large")
	}
	var pair struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal(body, &pair); err != nil {
		// The decoder may quote the input, which contains the private key.
		return nil, nil, errors.New("certificate response is not valid json")
	}
	return []byte(pair.Cert), []byte(pair.Key), nil
}

// withoutURL drops the request URL that net/http adds to its errors.
func (c *Client) withoutURL(err error) error {
	var urlErr *url.Error
	for errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	message := err.Error()
	if strings.Contains(message, "token=") || c.Token != "" && strings.Contains(message, c.Token) {
		return errors.New("request failed")
	}
	return err
}
