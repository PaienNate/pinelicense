package pinelicense

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/PaienNate/pinelicense/internal/gm"
)

// MachineSnapshot 描述本机指纹的采集来源，便于排查与日志记录。
type MachineSnapshot struct {
	Fingerprint string    `json:"fingerprint"`
	Algorithm   Algorithm `json:"algorithm"`
	OS          string    `json:"os"`
	Arch        string    `json:"arch"`
	Signals     []string  `json:"signals"`
}

// MachineID 采集当前主机的跨平台稳定硬件/系统指纹，返回形如
// "A1B2C3D4-E5F60718-9A0B1C2D-3E4F5A6B" 的 32 位十六进制机器码。
// 若需绑定自定义 ID（例如 clusterId），可直接传入 Config.TargetID 覆盖。
func MachineID() (string, error) {
	return MachineIDWithAlgorithm(AlgSM2)
}

// MachineIDWithAlgorithm 按指定算法采集本机机器码（当前仅支持 SM2/SM3）。
func MachineIDWithAlgorithm(alg Algorithm) (string, error) {
	snap, err := CollectMachineSnapshotWithAlgorithm(alg)
	if err != nil {
		return "", err
	}
	return snap.Fingerprint, nil
}

// CollectMachineSnapshot 采集本机指纹并返回参与计算的信号项。
func CollectMachineSnapshot() (*MachineSnapshot, error) {
	return CollectMachineSnapshotWithAlgorithm(AlgSM2)
}

// CollectMachineSnapshotWithAlgorithm 按指定算法采集本机指纹（当前仅支持 SM2/SM3）。
func CollectMachineSnapshotWithAlgorithm(alg Algorithm) (*MachineSnapshot, error) {
	if _, err := parseAlgorithmRequired(alg); err != nil {
		return nil, err
	}
	rawParts, signalNames, err := collectRawMachineParts()
	if err != nil {
		return nil, err
	}
	sum := gm.SumSM3([]byte(machineDomain + strings.Join(rawParts, "|")))
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:16]))
	formatted := fmt.Sprintf("%s-%s-%s-%s", hexStr[0:8], hexStr[8:16], hexStr[16:24], hexStr[24:32])

	return &MachineSnapshot{
		Fingerprint: formatted,
		Algorithm:   AlgSM2,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Signals:     signalNames,
	}, nil
}

func collectRawMachineParts() ([]string, []string, error) {
	var rawParts []string
	var signalNames []string

	if osID := readOSMachineID(); osID != "" {
		rawParts = append(rawParts, "os_id:"+osID)
		signalNames = append(signalNames, "os_machine_id")
	}

	if macs := collectStableMACs(); len(macs) > 0 {
		rawParts = append(rawParts, "macs:"+strings.Join(macs, ","))
		signalNames = append(signalNames, fmt.Sprintf("mac(%d)", len(macs)))
	}

	// 若既无系统机器 ID 也无网卡（极端容器环境），退化到主机名
	if len(rawParts) == 0 {
		if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
			rawParts = append(rawParts, "host:"+strings.TrimSpace(host))
			signalNames = append(signalNames, "hostname_fallback")
		}
	}

	if len(rawParts) == 0 {
		return nil, nil, errors.New("pinelicense: unable to collect machine fingerprint")
	}

	rawParts = append(rawParts, "goos:"+runtime.GOOS, "goarch:"+runtime.GOARCH)
	return rawParts, signalNames, nil
}

func readOSMachineID() string {
	switch runtime.GOOS {
	case "windows":
		return readWindowsMachineGUID()
	case "linux":
		return readLinuxMachineID()
	case "darwin":
		return readDarwinPlatformUUID()
	default:
		return ""
	}
}

func readWindowsMachineGUID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "reg", "query",
		`HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.EqualFold(fields[0], "MachineGuid") {
			return strings.ToLower(strings.TrimSpace(fields[len(fields)-1]))
		}
	}
	return ""
}

func readLinuxMachineID() string {
	candidates := []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/sys/class/dmi/id/product_uuid",
	}
	for _, path := range candidates {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(string(b)))
		if v != "" {
			return v
		}
	}
	return ""
}

func readDarwinPlatformUUID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "IOPlatformUUID") {
			parts := strings.Split(line, "=")
			if len(parts) == 2 {
				v := strings.Trim(strings.TrimSpace(parts[1]), `"`)
				if v != "" {
					return strings.ToLower(v)
				}
			}
		}
	}
	return ""
}

func collectStableMACs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var macs []string
	seen := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) < 6 {
			continue
		}
		// 跳过常见虚拟网桥/容器临时网卡，提升指纹稳定性
		name := strings.ToLower(iface.Name)
		if isVirtualInterface(name) {
			continue
		}
		// 跳过本地管理位 (LAA, locally administered) 随机 MAC
		if iface.HardwareAddr[0]&0x02 != 0 {
			continue
		}
		mac := strings.ToLower(iface.HardwareAddr.String())
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		if _, ok := seen[mac]; !ok {
			seen[mac] = struct{}{}
			macs = append(macs, mac)
		}
	}
	sort.Strings(macs)
	return macs
}

func isVirtualInterface(name string) bool {
	prefixes := []string{
		"docker", "veth", "br-", "cni", "flannel", "cali", "tun", "tap",
		"wg", "tailscale", "virbr", "vboxnet", "vmnet", "utun", "lo",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
