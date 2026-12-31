package notify

import (
	"context"
	"testing"
)

// A rate-limit reply arrives as HTTP 200 with a platform code. A permanent
// error drops the finding without a retry.
func TestDingTalkRateLimitIsRetryable(t *testing.T) {
	t.Parallel()
	for _, reply := range []string{
		`{"errcode":410100,"errmsg":"send too fast"}`,
		`{"errcode":130101,"errmsg":"send too fast, exceed 20 times per minute"}`,
		`{"errcode":-1,"errmsg":"system busy"}`,
	} {
		srv := capturePost(t, reply, nil)
		_, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
		if err == nil || IsPermanent(err) {
			t.Errorf("reply %s: want a retryable error, got %v", reply, err)
		}
	}
}

func TestFeishuRateLimitIsRetryable(t *testing.T) {
	t.Parallel()
	srv := capturePost(t, `{"code":11232,"msg":"frequency limited"}`, nil)
	_, err := (feishuChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err == nil || IsPermanent(err) {
		t.Errorf("want a retryable error, got %v", err)
	}
}

func TestFeishuOtherErrorCodesStayPermanent(t *testing.T) {
	t.Parallel()
	srv := capturePost(t, `{"code":19021,"msg":"sign match fail"}`, nil)
	_, err := (feishuChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Errorf("a bad signature needs a config change, want a permanent error, got %v", err)
	}
}
