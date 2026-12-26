package traffic

import (
	"bytes"
	"database/sql"
	"errors"
	"strings"
)

// Unchunked returns a stored body without its chunk framing. Only what a raw tool sent
// itself (RecordWireExchange) is stored with it, and its head has the line ends of the wire.
func Unchunked(head string, body []byte) []byte {
	if !strings.Contains(head, "\r\n") || !wireChunked(rawHeadHeader([]byte(head))) {
		return body
	}
	if sent := dechunkBodyPrefix(body, len(body)); len(sent) > 0 || bytes.HasPrefix(body, []byte("0")) {
		return sent
	}
	return body // it has no chunks
}

// BlobHead returns the head a stored blob was sent with, which names its compression. When
// several exchanges have the same bytes, one that names it counts. A message of a stream has
// no head of its own.
func (t *Traffic) BlobHead(hash string) (head string, err error) {
	err = t.db.QueryRow(`SELECT head FROM (
SELECT b.resp_head AS head FROM blob_refs r JOIN exchange_bodies b ON b.id=r.exchange_id WHERE r.hash=?1 AND b.resp_blob=?1
UNION ALL SELECT b.req_head FROM blob_refs r JOIN exchange_bodies b ON b.id=r.exchange_id WHERE r.hash=?1 AND b.req_blob=?1
UNION ALL SELECT '' FROM blob_refs r JOIN stream_messages m ON m.exchange_id=r.exchange_id WHERE r.hash=?1 AND m.payload_blob=?1
) ORDER BY head LIKE ?2 DESC LIMIT 1`, strings.ToLower(strings.TrimSpace(hash)), "%\ncontent-encoding%").Scan(&head)
	if errors.Is(err, sql.ErrNoRows) {
		err = errors.New("no recorded request has this body any more, ask an admin for it")
	}
	return head, err
}

// shown is one side of an exchange as o.Body lets the reader have it. A body it refuses is
// left out, and note says why.
func (o HARExportOptions) shown(head string, body []byte) (_ string, _ []byte, note string) {
	if o.Body == nil {
		return head, body, ""
	}
	fits, shown, err := o.Body(head, body)
	if err != nil {
		return head, nil, err.Error()
	}
	return fits, shown, ""
}
