package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

type SyncResult struct {
	Node         *NodeInfo
	NodeChanged  bool
	Users        []UserInfo
	UsersChanged bool
	Alive        map[int]int
	AliveIPs     map[int][]string // nil if the panel only sends counts
	AliveChanged bool
}

type UnifiedResponseError struct {
	Err error
}

func (e *UnifiedResponseError) Error() string {
	return e.Err.Error()
}

func (e *UnifiedResponseError) Unwrap() error {
	return e.Err
}

type unifiedBody struct {
	Message   string            `json:"message"`
	Config    json.RawMessage   `json:"config"`
	User      json.RawMessage   `json:"user"`
	AliveList json.RawMessage   `json:"alivelist"`
	Etag      map[string]string `json:"etag"`
}

type unifiedRequest struct {
	NodeID     int               `json:"node_id,omitempty"`
	Etag       map[string]string `json:"etag,omitempty"`
	Traffic    map[int][]int64   `json:"traffic,omitempty"`
	Alive      map[int][]string  `json:"alive,omitempty"`
	NodeStatus *NodeStatus       `json:"nodestatus,omitempty"`
}

type segmentState struct {
	NotModified bool `json:"not_modified"`
	Unchanged   bool `json:"unchanged"`
}

func (c *Client) Bootstrap(ctx context.Context) (*SyncResult, error) {
	return c.postUnified(ctx, nil, true)
}

func (c *Client) postUnified(ctx context.Context, body *unifiedRequest, allowRetry bool) (*SyncResult, error) {
	client := c.client
	if !allowRetry && c.syncClient != nil {
		client = c.syncClient
	}

	req := client.R().SetContext(ctx)
	if body != nil {
		req.SetBody(body).ForceContentType("application/json")
	}

	r, err := req.Post("")
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("unified api failed: received nil response")
	}
	if r.StatusCode() == 304 {
		return &SyncResult{}, nil
	}
	if !r.IsSuccess() {
		return nil, fmt.Errorf("unified api failed: status %d: %s", r.StatusCode(), string(r.Body()))
	}

	var response unifiedBody
	if err := json.Unmarshal(r.Body(), &response); err != nil {
		return nil, &UnifiedResponseError{Err: fmt.Errorf("decode unified response error: %w", err)}
	}

	result := &SyncResult{}
	if segmentHasData(response.Config) {
		node, err := c.parseNodeInfo(response.Config)
		if err != nil {
			return nil, &UnifiedResponseError{Err: err}
		}
		result.Node = node
		result.NodeChanged = true
	}

	if segmentHasData(response.User) {
		var users []UserInfo
		if err := json.Unmarshal(response.User, &users); err != nil {
			return nil, &UnifiedResponseError{Err: fmt.Errorf("decode unified user segment error: %w", err)}
		}
		result.Users = users
		result.UsersChanged = true
	}

	if segmentHasData(response.AliveList) {
		alive, ips, err := parseAliveList(response.AliveList)
		if err != nil {
			return nil, &UnifiedResponseError{Err: fmt.Errorf("decode unified alivelist segment error: %w", err)}
		}
		result.Alive = alive
		result.AliveIPs = ips
		result.AliveChanged = true
	}

	if c.etags == nil {
		c.etags = make(map[string]string)
	}
	for key, etag := range response.Etag {
		c.etags[key] = etag
	}

	return result, nil
}

func (c *Client) copyEtags() map[string]string {
	if len(c.etags) == 0 {
		return nil
	}
	etags := make(map[string]string, len(c.etags))
	for key, etag := range c.etags {
		etags[key] = etag
	}
	return etags
}

// parseAliveList returns the online IP counts and, if the panel sends them, the
// online IPs. A nil ips map means the field is missing; an empty one means that
// nobody is online.
func parseAliveList(raw json.RawMessage) (alive map[int]int, ips map[int][]string, err error) {
	alive = make(map[int]int)
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err == nil {
		if list, ok := object["ips"]; ok {
			ips = make(map[int][]string)
			if err := json.Unmarshal(list, &ips); err != nil {
				return nil, nil, err
			}
			if ips == nil { // JSON null
				ips = make(map[int][]string)
			}
		}
		if wrapped, ok := object["alive"]; ok {
			raw = wrapped
		} else if ips != nil {
			return alive, ips, nil
		}
	}

	if !segmentHasData(raw) {
		return alive, ips, nil
	}
	if err := json.Unmarshal(raw, &alive); err != nil {
		return nil, nil, err
	}
	return alive, ips, nil
}

func segmentHasData(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return false
	}
	var state segmentState
	if err := json.Unmarshal(raw, &state); err == nil && (state.NotModified || state.Unchanged) {
		return false
	}
	return true
}
