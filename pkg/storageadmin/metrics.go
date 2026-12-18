package storageadmin

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

type APIServerMetricsSnapshot struct {
	ProcessStartTimeSeconds    float64
	ExecutingArkPVCCreate      float64
	ExecutingExempt            float64
	IndeterminatePVCWriteTotal float64
	HasFlowControlArkPVCCreate bool
	HasFlowControlExempt       bool
	HasRequestTotal            bool
	HasRequestTerminations     bool
	HasProcessStartTime        bool
}

var definitePVCResponseCodes = map[string]bool{
	"200": true,
	"201": true,
	"202": true,
	"400": true,
	"401": true,
	"403": true,
	"404": true,
	"409": true,
	"415": true,
	"422": true,
	"429": true,
}

func (s *APIServerMetricsSnapshot) HasRequiredFamilies() bool {
	if s == nil {
		return false
	}
	return s.HasFlowControlArkPVCCreate &&
		s.HasFlowControlExempt &&
		s.HasRequestTotal &&
		s.HasRequestTerminations &&
		s.HasProcessStartTime
}

func ParseAPIServerMetrics(r io.Reader) (*APIServerMetricsSnapshot, error) {
	snap := &APIServerMetricsSnapshot{}
	sc := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 4*1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == "TYPE" {
				markOptionalCounterFamilyDeclared(snap, fields[2])
			}
			continue
		}
		candName := extractCandidateMetricName(line)
		name, labels, val, ok := parsePrometheusSampleLine(line)
		if !ok {
			if isWatchedMetricFamily(candName) {
				return nil, fmt.Errorf("malformed prometheus sample for %s", candName)
			}
			continue
		}
		if !isWatchedMetricFamily(name) {
			continue
		}
		if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
			return nil, fmt.Errorf("invalid prometheus value for %s", name)
		}
		switch name {
		case "process_start_time_seconds":
			if val <= 0 {
				return nil, fmt.Errorf("invalid process_start_time_seconds value %v", val)
			}
			snap.HasProcessStartTime = true
			snap.ProcessStartTimeSeconds = val
		case "apiserver_flowcontrol_current_executing_requests":
			switch labels["priority_level"] {
			case "ark-pvc-create":
				snap.HasFlowControlArkPVCCreate = true
				snap.ExecutingArkPVCCreate += val
			case "exempt":
				snap.HasFlowControlExempt = true
				snap.ExecutingExempt += val
			}
		case "apiserver_request_terminations_total":
			snap.HasRequestTerminations = true
			if isPVCWriteVerb(labels["verb"]) &&
				labels["group"] == "" &&
				labels["resource"] == "persistentvolumeclaims" &&
				labels["subresource"] == "" {
				snap.IndeterminatePVCWriteTotal += val
			}
		case "apiserver_request_total":
			snap.HasRequestTotal = true
			if isPVCWriteVerb(labels["verb"]) &&
				labels["group"] == "" &&
				labels["version"] == "v1" &&
				labels["resource"] == "persistentvolumeclaims" &&
				labels["subresource"] == "" &&
				labels["dry_run"] == "" &&
				!definitePVCResponseCodes[labels["code"]] {
				snap.IndeterminatePVCWriteTotal += val
			}
		case "etcd_request_errors_total":
			if labels["type"] == "persistentvolumeclaims" &&
				isEtcdWriteOperation(labels["operation"]) {
				snap.IndeterminatePVCWriteTotal += val
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return snap, nil
}

func isWatchedMetricFamily(name string) bool {
	switch name {
	case "process_start_time_seconds",
		"apiserver_flowcontrol_current_executing_requests",
		"apiserver_request_total",
		"apiserver_request_terminations_total",
		"etcd_request_errors_total":
		return true
	default:
		return false
	}
}

func extractCandidateMetricName(line string) string {
	if braceIdx := strings.IndexByte(line, '{'); braceIdx >= 0 {
		return strings.TrimSpace(line[:braceIdx])
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func markOptionalCounterFamilyDeclared(snap *APIServerMetricsSnapshot, name string) {
	if name == "apiserver_request_terminations_total" {
		snap.HasRequestTerminations = true
	}
}

func isPVCWriteVerb(verb string) bool {
	return verb == "POST" || verb == "PATCH" || verb == "APPLY"
}

func isEtcdWriteOperation(op string) bool {
	return op == "create" || op == "update" || op == "patch"
}

func parsePrometheusSampleLine(line string) (string, map[string]string, float64, bool) {
	var name string
	var labelBody string
	var rest string

	if braceIdx := strings.IndexByte(line, '{'); braceIdx >= 0 {
		name = strings.TrimSpace(line[:braceIdx])
		endBrace := findClosingBrace(line, braceIdx+1)
		if endBrace < 0 {
			return "", nil, 0, false
		}
		labelBody = line[braceIdx+1 : endBrace]
		rest = strings.TrimSpace(line[endBrace+1:])
	} else {
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields) > 3 {
			return "", nil, 0, false
		}
		name = fields[0]
		rest = strings.Join(fields[1:], " ")
	}
	if !isValidMetricIdent(name) || rest == "" {
		return "", nil, 0, false
	}
	valFields := strings.Fields(rest)
	if len(valFields) == 0 || len(valFields) > 2 {
		return "", nil, 0, false
	}
	val, err := strconv.ParseFloat(valFields[0], 64)
	if err != nil {
		return "", nil, 0, false
	}
	if len(valFields) == 2 {
		if _, tsErr := strconv.ParseInt(valFields[1], 10, 64); tsErr != nil {
			return "", nil, 0, false
		}
	}
	labels, ok := parsePrometheusLabels(labelBody)
	if !ok {
		return "", nil, 0, false
	}
	return name, labels, val, true
}

func isValidMetricIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func findClosingBrace(s string, start int) int {
	inQuote := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '}' && !inQuote {
			return i
		}
	}
	return -1
}

func parsePrometheusLabels(raw string) (map[string]string, bool) {
	out := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq <= 0 {
			return nil, false
		}
		key := strings.TrimSpace(raw[i : i+eq])
		if !isValidMetricIdent(key) {
			return nil, false
		}
		i += eq + 1
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n || raw[i] != '"' {
			return nil, false
		}
		i++
		var val strings.Builder
		escaped := false
		closed := false
		for i < n {
			c := raw[i]
			i++
			if escaped {
				switch c {
				case 'n':
					val.WriteByte('\n')
				case '\\', '"':
					val.WriteByte(c)
				default:
					val.WriteByte(c)
				}
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				closed = true
				break
			}
			val.WriteByte(c)
		}
		if !closed {
			return nil, false
		}
		out[key] = val.String()
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i < n {
			if raw[i] != ',' {
				return nil, false
			}
			i++
		}
	}
	return out, true
}
