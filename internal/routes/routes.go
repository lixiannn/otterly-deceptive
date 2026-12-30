package routes

import (
	"fmt"
	"net/url"
	"strings"
)

type Segment struct {
	Literal   string
	Parameter bool
}

type Template []Segment

func Parse(path string) (Template, error) {
	if path == "" || path[0] != '/' || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("route %q must be an absolute path without a query or fragment", path)
	}
	if path == "/" {
		return Template{{Literal: ""}}, nil
	}
	path = strings.TrimSuffix(path, "/")
	raw := strings.Split(strings.TrimPrefix(path, "/"), "/")
	out := make(Template, 0, len(raw))
	for _, part := range raw {
		if part == "" {
			return nil, fmt.Errorf("route %q contains an empty segment", path)
		}
		if strings.Contains(part, "{") || strings.Contains(part, "}") {
			if len(part) < 3 || part[0] != '{' || part[len(part)-1] != '}' || strings.Count(part, "{") != 1 || strings.Count(part, "}") != 1 {
				return nil, fmt.Errorf("route %q has a partial or malformed parameter", path)
			}
			name := part[1 : len(part)-1]
			if !validParam(name) {
				return nil, fmt.Errorf("route %q has invalid parameter %q", path, name)
			}
			out = append(out, Segment{Parameter: true})
			continue
		}
		if strings.ContainsAny(part, "\\\x00") {
			return nil, fmt.Errorf("route %q contains an invalid character", path)
		}
		out = append(out, Segment{Literal: part})
	}
	return out, nil
}

func validParam(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i, r := range name {
		if !(r == '_' || r == '-' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func (t Template) String() string {
	parts := make([]string, 0, len(t))
	for _, seg := range t {
		if seg.Parameter {
			parts = append(parts, "{}")
		} else {
			parts = append(parts, seg.Literal)
		}
	}
	return "/" + strings.Join(parts, "/")
}

func Overlap(left, right Template) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i].Parameter || right[i].Parameter {
			continue
		}
		if left[i].Literal != right[i].Literal {
			return false
		}
	}
	return true
}

func MoreSpecific(left, right Template) bool {
	for index := 0; index < len(left) && index < len(right); index++ {
		if left[index].Parameter == right[index].Parameter {
			continue
		}
		return !left[index].Parameter
	}
	return false
}

func Ambiguous(left, right Template) bool {
	if !Overlap(left, right) {
		return false
	}
	for index := range left {
		if left[index].Parameter != right[index].Parameter {
			return false
		}
	}
	return true
}

func Match(template Template, escapedPath string) (map[string]string, bool) {
	if escapedPath == "" || escapedPath[0] != '/' {
		return nil, false
	}
	if escapedPath == "/" {
		return map[string]string{}, len(template) == 1 && !template[0].Parameter && template[0].Literal == ""
	}
	escapedPath = strings.TrimSuffix(escapedPath, "/")
	parts := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	if len(parts) != len(template) {
		return nil, false
	}
	values := map[string]string{}
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		decoded, err := url.PathUnescape(part)
		if err != nil || strings.Contains(decoded, "/") || strings.ContainsRune(decoded, 0) {
			return nil, false
		}
		seg := template[i]
		if seg.Parameter {
			if decoded == "" {
				return nil, false
			}
			values[fmt.Sprintf("param%d", i)] = decoded
			continue
		}
		if decoded != seg.Literal {
			return nil, false
		}
	}
	return values, true
}

func MethodsOverlap(left, right string) bool {
	left, right = strings.ToUpper(left), strings.ToUpper(right)
	if left == right {
		return true
	}
	getHead := func(method string) bool { return method == "GET" || method == "HEAD" }
	if getHead(left) && getHead(right) {
		return true
	}
	return left == "OPTIONS" || right == "OPTIONS"
}
