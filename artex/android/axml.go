package android

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Android binary XML (AXML) chunk types and layouts, matching
// frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h.
const (
	resChunkStringPool  = 0x0001
	resChunkXML         = 0x0003
	resChunkStartNS     = 0x0100
	resChunkEndNS       = 0x0101
	resChunkStartElem   = 0x0102
	resChunkEndElem     = 0x0103
	resChunkCDATA       = 0x0104
	resChunkResourceMap = 0x0180

	axmlAttrStride = 20
	maxXMLDepth    = 512
)

// xmlNode is the small element tree both the binary and the plain XML parsers
// produce. Attrs holds attribute local names; values are strings ("true" /
// "false" for booleans, decimal for integers, "@0x..." for raw references).
type xmlNode struct {
	Tag   string
	Attrs map[string]string
	Kids  []*xmlNode
	Text  string
}

// parseXMLDocument accepts either a plain UTF-8 XML document or Android binary
// XML. AndroidManifest.xml is binary XML in almost every built APK; plain XML
// occurs in hand-built or test packages.
func parseXMLDocument(data []byte) (*xmlNode, error) {
	trimmed := bytes.TrimLeft(data, "\xef\xbb\xbf \t\r\n")
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return parsePlainXML(trimmed)
	}
	return parseBinaryXML(data)
}

func parsePlainXML(data []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	var root *xmlNode
	var stack []*xmlNode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLDepth {
				return nil, fmt.Errorf("xml: nesting depth exceeds %d", maxXMLDepth)
			}
			n := &xmlNode{Tag: t.Name.Local, Attrs: map[string]string{}}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				if _, ok := n.Attrs[a.Name.Local]; !ok {
					n.Attrs[a.Name.Local] = a.Value
				}
			}
			if root == nil {
				root = n
			} else if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Kids = append(parent.Kids, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("xml: empty document")
	}
	return root, nil
}

func parseBinaryXML(data []byte) (*xmlNode, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("axml: document too short")
	}
	typ := binary.LittleEndian.Uint16(data[0:2])
	headerSize := int(binary.LittleEndian.Uint16(data[2:4]))
	total := int(binary.LittleEndian.Uint32(data[4:8]))
	if typ != resChunkXML || headerSize < 8 {
		return nil, fmt.Errorf("axml: not an Android binary XML document")
	}
	if total < headerSize || total > len(data) {
		total = len(data)
	}
	var strs []string
	var resIDs []uint32
	var root *xmlNode
	var stack []*xmlNode
	off := headerSize
	for off+8 <= total {
		ct := binary.LittleEndian.Uint16(data[off : off+2])
		chs := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		csz := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if csz < 8 || chs < 8 || chs > csz || off+csz > total {
			return nil, fmt.Errorf("axml: malformed chunk at offset %d", off)
		}
		chunk := data[off : off+csz]
		switch ct {
		case resChunkStringPool:
			parsed, err := parseStringPool(chunk)
			if err != nil {
				return nil, err
			}
			strs = parsed
		case resChunkResourceMap:
			count := (csz - chs) / 4
			if count < 0 {
				count = 0
			}
			resIDs = make([]uint32, count)
			for i := 0; i < count; i++ {
				p := chs + i*4
				if p+4 > csz {
					break
				}
				resIDs[i] = binary.LittleEndian.Uint32(chunk[p : p+4])
			}
		case resChunkStartElem:
			if len(stack) >= maxXMLDepth {
				return nil, fmt.Errorf("axml: nesting depth exceeds %d", maxXMLDepth)
			}
			node, err := parseStartElement(chunk, chs, strs, resIDs)
			if err != nil {
				return nil, err
			}
			if root == nil {
				root = node
			} else if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Kids = append(parent.Kids, node)
			}
			stack = append(stack, node)
		case resChunkEndElem:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case resChunkCDATA:
			if len(stack) > 0 && chs+12 <= len(chunk) {
				rawIdx := binary.LittleEndian.Uint32(chunk[chs : chs+4])
				dtype := chunk[chs+7]
				data := binary.LittleEndian.Uint32(chunk[chs+8 : chs+12])
				if t := formatTypedValue(strs, rawIdx, dtype, data); t != "" {
					stack[len(stack)-1].Text += t
				}
			}
		}
		off += csz
	}
	if root == nil {
		return nil, fmt.Errorf("axml: no root element")
	}
	return root, nil
}

func parseStringPool(chunk []byte) ([]string, error) {
	if len(chunk) < 28 {
		return nil, fmt.Errorf("axml: short string pool")
	}
	headerSize := int(binary.LittleEndian.Uint16(chunk[2:4]))
	count := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	utf8Mode := flags&0x100 != 0
	if headerSize < 28 || count < 0 || headerSize+count*4 > len(chunk) || stringsStart < 0 || stringsStart > len(chunk) {
		return nil, fmt.Errorf("axml: invalid string pool")
	}
	out := make([]string, count)
	for i := 0; i < count; i++ {
		rel := int(binary.LittleEndian.Uint32(chunk[headerSize+i*4 : headerSize+i*4+4]))
		p := stringsStart + rel
		if p < 0 || p >= len(chunk) {
			continue
		}
		if utf8Mode {
			_, n1 := readVarLen8(chunk[p:])
			if p+n1 >= len(chunk) {
				continue
			}
			byteLen, n2 := readVarLen8(chunk[p+n1:])
			start := p + n1 + n2
			if start < 0 || start > len(chunk) || byteLen < 0 {
				continue
			}
			end := start + byteLen
			if end < start || end > len(chunk) {
				end = len(chunk)
			}
			out[i] = string(chunk[start:end])
		} else {
			units, n := readVarLen16(chunk[p:])
			start := p + n
			if start < 0 || start > len(chunk) || units < 0 {
				continue
			}
			maxUnits := (len(chunk) - start) / 2
			if units > maxUnits {
				units = maxUnits
			}
			end := start + units*2
			raw := make([]uint16, 0, units)
			for j := start; j+1 < end; j += 2 {
				raw = append(raw, binary.LittleEndian.Uint16(chunk[j:j+2]))
			}
			out[i] = string(utf16.Decode(raw))
		}
	}
	return out, nil
}

func readVarLen8(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 0
	}
	v := int(b[0])
	if v&0x80 != 0 {
		if len(b) < 2 {
			return v & 0x7f, 1
		}
		return ((v & 0x7f) << 8) | int(b[1]), 2
	}
	return v, 1
}

func readVarLen16(b []byte) (int, int) {
	if len(b) < 2 {
		return 0, len(b)
	}
	v := int(binary.LittleEndian.Uint16(b[:2]))
	if v&0x8000 != 0 {
		if len(b) < 4 {
			return v & 0x7fff, 2
		}
		return ((v & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(b[2:4])), 4
	}
	return v, 2
}

func parseStartElement(chunk []byte, headerSize int, strs []string, resIDs []uint32) (*xmlNode, error) {
	if headerSize < 0 || headerSize+20 > len(chunk) {
		return nil, fmt.Errorf("axml: truncated start element")
	}
	ext := chunk[headerSize:]
	nameIdx := binary.LittleEndian.Uint32(ext[4:8])
	attrStart := int(binary.LittleEndian.Uint16(ext[8:10]))
	attrSize := int(binary.LittleEndian.Uint16(ext[10:12]))
	attrCount := int(binary.LittleEndian.Uint16(ext[12:14]))
	if attrSize < axmlAttrStride {
		attrSize = axmlAttrStride
	}
	node := &xmlNode{Tag: stringAt(strs, nameIdx), Attrs: map[string]string{}}
	base := headerSize + attrStart
	for i := 0; i < attrCount; i++ {
		p := base + i*attrSize
		if p+axmlAttrStride > len(chunk) {
			break
		}
		nameIndex := binary.LittleEndian.Uint32(chunk[p+4 : p+8])
		rawIndex := binary.LittleEndian.Uint32(chunk[p+8 : p+12])
		dataType := chunk[p+15]
		data := binary.LittleEndian.Uint32(chunk[p+16 : p+20])
		name := stringAt(strs, nameIndex)
		if name == "" {
			name = androidAttrName(resIDAt(resIDs, nameIndex))
		}
		if name == "" {
			continue
		}
		val := formatTypedValue(strs, rawIndex, dataType, data)
		if _, exists := node.Attrs[name]; !exists {
			node.Attrs[name] = val
		}
	}
	return node, nil
}

func stringAt(strs []string, idx uint32) string {
	if int(idx) < len(strs) && idx != 0xffffffff {
		return strs[idx]
	}
	return ""
}

func resIDAt(resIDs []uint32, idx uint32) uint32 {
	if int(idx) < len(resIDs) && idx != 0xffffffff {
		return resIDs[idx]
	}
	return 0
}

// formatTypedValue renders a Res_value into the string form xmlNode uses.
func formatTypedValue(strs []string, rawIndex uint32, dataType byte, data uint32) string {
	switch dataType {
	case 0x03: // TYPE_STRING
		return stringAt(strs, data)
	case 0x12: // TYPE_INT_BOOLEAN
		if data != 0 {
			return "true"
		}
		return "false"
	case 0x10: // TYPE_INT_DEC
		return strconv.FormatInt(int64(int32(data)), 10)
	case 0x11: // TYPE_INT_HEX
		return fmt.Sprintf("0x%x", data)
	case 0x01: // TYPE_REFERENCE
		return fmt.Sprintf("@0x%08x", data)
	case 0x00: // TYPE_NULL
		if rawIndex != 0xffffffff {
			return stringAt(strs, rawIndex)
		}
		return ""
	default:
		if rawIndex != 0xffffffff {
			if s := stringAt(strs, rawIndex); s != "" {
				return s
			}
		}
		return strconv.FormatUint(uint64(data), 10)
	}
}

// androidAttrName maps the framework attribute resource ids that matter for
// manifest extraction to their local names. It is only a fallback: compiled
// manifests normally carry the attribute name string next to its resource id.
func androidAttrName(resID uint32) string {
	switch resID {
	case 0x01010001:
		return "label"
	case 0x01010002:
		return "icon"
	case 0x01010003:
		return "name"
	case 0x01010006:
		return "permission"
	case 0x01010007:
		return "readPermission"
	case 0x01010008:
		return "writePermission"
	case 0x01010009:
		return "protectionLevel"
	case 0x0101000a:
		return "permissionGroup"
	case 0x0101000b:
		return "sharedUserId"
	case 0x0101000e:
		return "enabled"
	case 0x0101000f:
		return "debuggable"
	case 0x01010010:
		return "exported"
	case 0x01010012:
		return "taskAffinity"
	case 0x01010018:
		return "authorities"
	case 0x0101001b:
		return "grantUriPermissions"
	case 0x0101001c:
		return "priority"
	case 0x0101001d:
		return "launchMode"
	case 0x01010024:
		return "value"
	case 0x01010025:
		return "resource"
	case 0x01010026:
		return "mimeType"
	case 0x01010027:
		return "scheme"
	case 0x01010028:
		return "host"
	case 0x01010029:
		return "port"
	case 0x0101002a:
		return "path"
	case 0x0101002b:
		return "pathPrefix"
	case 0x0101002c:
		return "pathPattern"
	case 0x0101020c:
		return "minSdkVersion"
	case 0x0101021b:
		return "versionCode"
	case 0x0101021c:
		return "versionName"
	case 0x01010270:
		return "targetSdkVersion"
	case 0x01010272:
		return "testOnly"
	case 0x0101027f:
		return "backupAgent"
	case 0x01010280:
		return "allowBackup"
	case 0x01010473:
		return "fullBackupOnly"
	case 0x010104eb:
		return "fullBackupContent"
	case 0x010104ec:
		return "usesCleartextTraffic"
	case 0x010104ee:
		return "autoVerify"
	case 0x01010527:
		return "networkSecurityConfig"
	}
	return ""
}

// walkXML visits n and all descendants in document order.
func walkXML(n *xmlNode, fn func(*xmlNode)) {
	if n == nil {
		return
	}
	fn(n)
	for _, k := range n.Kids {
		walkXML(k, fn)
	}
}

// findChild returns the first direct child whose tag matches, case-insensitively.
func findChild(n *xmlNode, tag string) *xmlNode {
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if strings.EqualFold(k.Tag, tag) {
			return k
		}
	}
	return nil
}
