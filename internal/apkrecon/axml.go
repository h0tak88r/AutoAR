package apkrecon

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// axml.go: a minimal binary-XML (AXML) reader and DEX string-pool reader,
// re-implementing in Go the static-parse subset of the browser engine's
// AXMLParser and DEXParser._strings (internal/api/ui/apkauditor/src/core/
// engine.js). Both parse untrusted bytes defensively: every read is bounds-
// checked and returns a zero value past the end rather than panicking.

// axmlNode is one element of the parsed manifest tree. Attribute values are
// string, int or bool, matching the browser engine's typed attribs.
type axmlNode struct {
	Tag      string
	attribs  map[string]any
	Children []*axmlNode
}

const (
	axmlStringPool = 0x0001
	axmlStartNS    = 0x0100
	axmlStartElem  = 0x0102
	axmlEndElem    = 0x0103
)

type axmlReader struct {
	b       []byte
	strings []string
}

func (r *axmlReader) u16(o int) int {
	if o < 0 || o+2 > len(r.b) {
		return 0
	}
	return int(binary.LittleEndian.Uint16(r.b[o:]))
}

func (r *axmlReader) u32(o int) uint32 {
	if o < 0 || o+4 > len(r.b) {
		return 0
	}
	return binary.LittleEndian.Uint32(r.b[o:])
}

// parseAXML parses a binary AndroidManifest.xml (or compiled res/xml). Returns
// nil when the bytes are not binary XML.
func parseAXML(b []byte) *axmlNode {
	if len(b) < 8 {
		return nil
	}
	r := &axmlReader{b: b}
	if r.u16(0) != 0x0003 { // RES_XML_TYPE
		return nil
	}
	var root, cur *axmlNode
	var stack []*axmlNode
	pos := 8
	for iter := 0; pos < len(b)-8 && iter < 200000; iter++ {
		if pos+8 > len(b) {
			break
		}
		ct := r.u16(pos)
		cs := int(r.u32(pos + 4))
		if cs <= 0 || cs > len(b) || pos+cs > len(b) {
			break
		}
		switch ct {
		case axmlStringPool:
			r.parseStringPool(pos)
		case axmlStartNS:
			// ignored
		case axmlStartElem:
			elem := r.parseStartElem(pos)
			if elem != nil {
				if cur != nil {
					stack = append(stack, cur)
					cur.Children = append(cur.Children, elem)
				} else {
					root = elem
				}
				cur = elem
			}
		case axmlEndElem:
			if n := len(stack); n > 0 {
				cur = stack[n-1]
				stack = stack[:n-1]
			}
		}
		pos += cs
	}
	return root
}

func (r *axmlReader) parseStringPool(off int) {
	headerSize := r.u16(off + 2)
	if headerSize == 0 {
		headerSize = 28
	}
	cnt := int(r.u32(off + 8))
	flags := r.u32(off + 16)
	strStart := int(r.u32(off + 20))
	isU8 := flags&0x100 != 0
	base := off + strStart
	if cnt < 0 || cnt > 2000000 {
		return
	}
	r.strings = make([]string, 0, cnt)
	for i := 0; i < cnt; i++ {
		tableOff := off + headerSize + i*4
		if tableOff+4 > len(r.b) {
			break
		}
		so := base + int(r.u32(tableOff))
		if so < base || so >= len(r.b) {
			r.strings = append(r.strings, "")
			continue
		}
		r.strings = append(r.strings, r.decodePoolString(so, isU8))
	}
}

func (r *axmlReader) decodePoolString(so int, isU8 bool) string {
	p := so
	if isU8 {
		// Two length prefixes (utf16 len, then byte len), each with the 0x80
		// high-bit continuation. We only need the byte length.
		if p >= len(r.b) {
			return ""
		}
		l1 := int(r.b[p])
		p++
		if l1&0x80 != 0 {
			if p >= len(r.b) {
				return ""
			}
			p++ // utf16 length high byte (unused)
		}
		if p >= len(r.b) {
			return ""
		}
		l2 := int(r.b[p])
		p++
		if l2&0x80 != 0 {
			if p >= len(r.b) {
				return ""
			}
			l2 = ((l2 & 0x7F) << 8) | int(r.b[p])
			p++
		}
		end := p + l2
		if end > len(r.b) {
			end = len(r.b)
		}
		return string(r.b[p:end])
	}
	// UTF-16LE
	if p+2 > len(r.b) {
		return ""
	}
	l := r.u16(p)
	p += 2
	if l&0x8000 != 0 {
		if p+2 > len(r.b) {
			return ""
		}
		l = ((l & 0x7FFF) << 16) | r.u16(p)
		p += 2
	}
	byteLen := l * 2
	end := p + byteLen
	if end > len(r.b) {
		end = len(r.b)
	}
	u16s := make([]uint16, 0, l)
	for q := p; q+2 <= end; q += 2 {
		u16s = append(u16s, binary.LittleEndian.Uint16(r.b[q:]))
	}
	return string(utf16.Decode(u16s))
}

func (r *axmlReader) str(idx uint32) string {
	if idx == 0xFFFFFFFF || int(idx) >= len(r.strings) {
		return ""
	}
	return r.strings[idx]
}

func (r *axmlReader) parseStartElem(off int) *axmlNode {
	if off+36 > len(r.b) {
		return nil
	}
	nameIdx := r.u32(off + 20)
	attrStart := r.u16(off + 24)
	attrSize := r.u16(off + 26)
	if attrSize < 20 {
		attrSize = 20
	}
	attrCnt := r.u16(off + 28)
	elem := &axmlNode{Tag: r.str(nameIdx), attribs: map[string]any{}}
	attrsBase := off + 16 + attrStart
	for i := 0; i < attrCnt; i++ {
		ao := attrsBase + i*attrSize
		if ao+20 > len(r.b) {
			break
		}
		nm := r.u32(ao + 4)
		rs := r.u32(ao + 8)
		var dt byte
		if ao+15 < len(r.b) {
			dt = r.b[ao+15]
		}
		dv := r.u32(ao + 16)
		key := r.str(nm)
		if key == "" {
			continue
		}
		var val any
		switch dt {
		case 0x03: // string
			val = r.str(rs)
		case 0x10: // int dec
			val = int(int32(dv))
		case 0x11: // int hex
			val = fmt.Sprintf("0x%x", dv)
		case 0x12: // boolean
			val = dv != 0
		default:
			if s := r.str(rs); s != "" {
				val = s
			} else {
				val = int(int32(dv))
			}
		}
		elem.attribs[key] = val
	}
	return elem
}

// ── manifest tree helpers (mirror engine.js findAll/findFirst) ─────────────

func findAll(node *axmlNode, tag string) []*axmlNode {
	if node == nil {
		return nil
	}
	var out []*axmlNode
	if node.Tag == tag {
		out = append(out, node)
	}
	for _, c := range node.Children {
		out = append(out, findAll(c, tag)...)
	}
	return out
}

func findFirst(node *axmlNode, tag string) *axmlNode {
	if node == nil {
		return nil
	}
	if node.Tag == tag {
		return node
	}
	for _, c := range node.Children {
		if f := findFirst(c, tag); f != nil {
			return f
		}
	}
	return nil
}

// attrStr returns the string form of an attribute value (the browser engine
// reads these as strings regardless of their binary type).
func attrStr(node *axmlNode, key string) string {
	if node == nil {
		return ""
	}
	switch v := node.attribs[key].(type) {
	case string:
		return v
	case int:
		return fmt.Sprint(v)
	case bool:
		if v {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

// attrTruthy mirrors engine.js truthy(v): v === true || v === 'true'.
func attrTruthy(node *axmlNode, key string) bool {
	if node == nil {
		return false
	}
	switch v := node.attribs[key].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	default:
		return false
	}
}

// attrInt reads an integer attribute (SDK versions), tolerating a 0x string.
func attrInt(node *axmlNode, key string) int {
	if node == nil {
		return 0
	}
	switch v := node.attribs[key].(type) {
	case int:
		return v
	case string:
		if n, ok := parseIntLoose(v); ok {
			return n
		}
	}
	return 0
}

// axmlToString renders the manifest tree to an indented XML-ish string so the
// URL/secret scanners see every attribute value (mirrors engine.js xmlToStr).
func axmlToString(node *axmlNode) string {
	var sb strings.Builder
	sb.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
	writeXML(&sb, node, 0)
	return sb.String()
}

func writeXML(sb *strings.Builder, node *axmlNode, depth int) {
	if node == nil {
		return
	}
	pad := strings.Repeat("  ", depth)
	sb.WriteString(pad)
	sb.WriteString("<")
	sb.WriteString(node.Tag)
	keys := make([]string, 0, len(node.attribs))
	for k := range node.attribs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteString(" ")
		sb.WriteString(k)
		sb.WriteString("=\"")
		sb.WriteString(xmlEscape(attrStr(node, k)))
		sb.WriteString("\"")
	}
	if len(node.Children) == 0 {
		sb.WriteString("/>\n")
		return
	}
	sb.WriteString(">\n")
	for _, c := range node.Children {
		writeXML(sb, c, depth+1)
	}
	sb.WriteString(pad)
	sb.WriteString("</")
	sb.WriteString(node.Tag)
	sb.WriteString(">\n")
}

func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

// ── DEX string pool (mirror engine.js DEXParser._strings) ──────────────────

// dexStrings reads the string pool of a classes*.dex. It reads only the
// string_ids table and string_data_items (ULEB128 utf16 length then MUTF-8
// bytes to a NUL) — no classes, methods or code — which is all URL/secret
// extraction needs. Non-dex or malformed bytes yield no strings.
func dexStrings(b []byte) []string {
	if len(b) < 112 {
		return nil
	}
	if string(b[0:4]) != "dex\n" {
		return nil
	}
	u32 := func(o int) uint32 {
		if o < 0 || o+4 > len(b) {
			return 0
		}
		return binary.LittleEndian.Uint32(b[o:])
	}
	strSize := int(u32(56))
	strOff := int(u32(60))
	if strSize <= 0 || strSize > 2000000 {
		return nil
	}
	limit := strSize
	if limit > maxDexStrings {
		limit = maxDexStrings
	}
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		tableOff := strOff + i*4
		if tableOff+4 > len(b) {
			break
		}
		dataOff := int(u32(tableOff))
		if dataOff <= 0 || dataOff >= len(b) {
			out = append(out, "")
			continue
		}
		// ULEB128 utf16 length (value unused; we stop at the NUL terminator).
		p := dataOff
		r, shift := 0, 0
		for itr := 0; ; itr++ {
			if p >= len(b) || itr > 5 {
				break
			}
			x := b[p]
			p++
			r |= int(x&0x7F) << shift
			shift += 7
			if x&0x80 == 0 {
				break
			}
		}
		if r > 4096 {
			out = append(out, "")
			continue
		}
		end := p
		maxEnd := p + 8192
		if maxEnd > len(b) {
			maxEnd = len(b)
		}
		for end < maxEnd && b[end] != 0 {
			end++
		}
		out = append(out, string(b[p:end]))
	}
	return out
}
