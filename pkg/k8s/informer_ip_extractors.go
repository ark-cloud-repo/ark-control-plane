package k8s

import (
	"encoding/json"
	"strings"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func appendCleanedIPs(dst []string, seen map[string]bool, raw string) []string {
	for _, part := range strings.Split(raw, ",") {
		cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
		if cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			dst = append(dst, cleaned)
		}
	}
	return dst
}

func firstCleanedIP(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
		if cleaned != "" {
			return cleaned
		}
	}
	return ""
}

func hasAnyArkAnnotation(maps ...map[string]string) bool {
	for _, m := range maps {
		for k := range m {
			if strings.HasPrefix(k, "ark.cloud/") {
				return true
			}
		}
	}
	return false
}

func extractVMDesiredIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	for _, nic := range extractSpecNicsOnly(u) {
		if nic.IpAddress != "" {
			ips = appendCleanedIPs(ips, seen, nic.IpAddress)
		}
	}
	if tmplAnns, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "annotations"); ok {
		if raw := tmplAnns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range tmplAnns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	return ips
}

func extractVMILiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	if ifaces, ok, _ := unstructured.NestedSlice(u.Object, "status", "interfaces"); ok {
		for _, item := range ifaces {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if raw := asString(m["ipAddress"]); raw != "" {
				ips = appendCleanedIPs(ips, seen, raw)
			}
			if rawList, ok := m["ipAddresses"].([]any); ok {
				for _, entry := range rawList {
					if raw := asString(entry); raw != "" {
						ips = appendCleanedIPs(ips, seen, raw)
					}
				}
			}
		}
	}
	return ips
}

func extractVMILiveInterfaceIPs(u *unstructured.Unstructured) map[string]string {
	if u == nil {
		return nil
	}
	ifaces, ok, _ := unstructured.NestedSlice(u.Object, "status", "interfaces")
	if !ok || len(ifaces) == 0 {
		return nil
	}
	out := make(map[string]string)
	for idx, item := range ifaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(asString(m["name"]))
		if name == "" && idx == 0 {
			name = "default"
		}
		if name == "" {
			continue
		}
		ip := firstCleanedIP(asString(m["ipAddress"]))
		if ip == "" {
			if rawList, ok := m["ipAddresses"].([]any); ok {
				for _, entry := range rawList {
					if cand := firstCleanedIP(asString(entry)); cand != "" {
						ip = cand
						break
					}
				}
			}
		}
		if ip != "" {
			out[name] = ip
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractPodLiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	if podIP, ok, _ := unstructured.NestedString(u.Object, "status", "podIP"); ok && podIP != "" {
		ips = appendCleanedIPs(ips, seen, podIP)
	}
	if podIPs, ok, _ := unstructured.NestedSlice(u.Object, "status", "podIPs"); ok {
		for _, item := range podIPs {
			if m, ok := item.(map[string]any); ok {
				if raw := asString(m["ip"]); raw != "" {
					ips = appendCleanedIPs(ips, seen, raw)
				}
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
		if raw := anns["ark.cloud/observed-ips"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
	}
	return ips
}

func extractSpecNicsOnly(u *unstructured.Unstructured) []*arkv1.NetworkAttachment {
	if u == nil {
		return nil
	}
	var nics []*arkv1.NetworkAttachment
	if rawNics, ok, _ := unstructured.NestedSlice(u.Object, "spec", "nics"); ok && len(rawNics) > 0 {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:    asString(m["nic_name"]),
					SubnetId:   asString(m["subnet_id"]),
					IpAddress:  firstCleanedIP(asString(m["ip_address"])),
					MacAddress: asString(m["mac_address"]),
					FloatingIp: asString(m["floating_ip"]),
					VlanId:     asUint32(m["vlan_id"]),
				})
			}
		}
		if len(nics) > 0 {
			return nics
		}
	}

	anns := u.GetAnnotations()
	if anns != nil {
		if rawJSON := strings.TrimSpace(anns["ark.cloud/nics"]); rawJSON != "" {
			var parsed []map[string]any
			if json.Unmarshal([]byte(rawJSON), &parsed) == nil && len(parsed) > 0 {
				for _, m := range parsed {
					nics = append(nics, &arkv1.NetworkAttachment{
						NicName:    asString(m["nic_name"]),
						SubnetId:   asString(m["subnet_id"]),
						IpAddress:  firstCleanedIP(asString(m["ip_address"])),
						MacAddress: asString(m["mac_address"]),
						FloatingIp: asString(m["floating_ip"]),
						VlanId:     asUint32(m["vlan_id"]),
					})
				}
				if len(nics) > 0 {
					return nics
				}
			}
		}
	}

	tmplAnns, _, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "annotations")
	ls := ""
	ipRaw := ""
	mac := ""
	for _, src := range []map[string]string{tmplAnns, anns} {
		if src == nil {
			continue
		}
		if ls == "" {
			ls = strings.TrimSpace(src["ovn.kubernetes.io/logical_switch"])
		}
		if ipRaw == "" {
			ipRaw = strings.TrimSpace(src["ovn.kubernetes.io/ip_address"])
		}
		if mac == "" {
			mac = strings.TrimSpace(src["ovn.kubernetes.io/mac_address"])
		}
	}
	if ls == "" && ipRaw == "" && mac == "" {
		return nil
	}
	if (ls == "ovn-default" || ls == "") && u.GetKind() == "Pod" && !hasAnyArkAnnotation(anns, tmplAnns) {
		return nil
	}
	return []*arkv1.NetworkAttachment{{
		NicName:    "eth0",
		SubnetId:   ls,
		IpAddress:  firstCleanedIP(ipRaw),
		MacAddress: mac,
	}}
}
