package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PaienNate/pinelicense"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "keygen":
		err = cmdKeygen(args)
	case "machine-id", "mid":
		err = cmdMachineID(args)
	case "gen":
		err = cmdGen(args)
	case "parse":
		err = cmdParse(args)
	case "verify":
		err = cmdVerify(args)
	case "selftest":
		err = cmdSelftest()
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`PineLicense 国密离线授权发证工具（SM2 + SM3 + Base58，纯标准库）

用法:
  licgen keygen     [--passphrase <助记词>] [--out-priv priv.key] [--out-pub pub.key]
  licgen machine-id [--detail]
  licgen gen        --priv <私钥或文件> [--target <机器码|自定义ID|auto>]
                    [--days 365 | --expire 2027-12-31 | --permanent]
                    [--product app] [--subject 客户名] [--edition enterprise] [--trial]
                    [--features a,b,c] [--limit users=10 --limit ips=50] [--meta env=prod] [--out code.txt]
  licgen parse      [--file code.txt | <code>] [--json]
  licgen verify     --pub <公钥或文件> [--target <id|auto>] [--product app] [--file code.txt | <code>]
  licgen selftest`)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	algStr := fs.String("alg", "sm2", "算法：sm2（国密 SM2 + SM3）")
	passphrase := fs.String("passphrase", "", "可选：根据助记词确定性派生固定公私钥")
	outPriv := fs.String("out-priv", "", "私钥输出文件路径（妥善保密，仅放发证端）")
	outPub := fs.String("out-pub", "", "公钥输出文件路径（嵌入到客户端 Go 代码中）")
	_ = fs.Parse(args)

	alg, err := pinelicense.ParseAlgorithm(*algStr)
	if err != nil {
		return err
	}
	var kp *pinelicense.KeyPair
	if *passphrase != "" {
		kp, err = pinelicense.DeriveKeyPairFromPassphraseWithAlgorithm(alg, *passphrase)
	} else {
		kp, err = pinelicense.GenerateKeyPairWithAlgorithm(alg)
	}
	if err != nil {
		return err
	}

	if *outPriv != "" {
		if err := os.WriteFile(*outPriv, []byte(kp.PrivateKeyB58+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("私钥已写入: %s\n", *outPriv)
	} else {
		fmt.Printf("PRIVATE_KEY = %s\n", kp.PrivateKeyB58)
	}

	if *outPub != "" {
		if err := os.WriteFile(*outPub, []byte(kp.PublicKeyB58+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("公钥已写入: %s\n", *outPub)
	} else {
		fmt.Printf("PUBLIC_KEY  = %s\n", kp.PublicKeyB58)
	}
	return nil
}

func cmdMachineID(args []string) error {
	fs := flag.NewFlagSet("machine-id", flag.ExitOnError)
	algStr := fs.String("alg", "sm2", "算法：sm2（国密 SM2 + SM3）")
	detail := fs.Bool("detail", false, "打印指纹采集详情（JSON）")
	_ = fs.Parse(args)

	alg, err := pinelicense.ParseAlgorithm(*algStr)
	if err != nil {
		return err
	}
	snap, err := pinelicense.CollectMachineSnapshotWithAlgorithm(alg)
	if err != nil {
		return err
	}
	if *detail {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	fmt.Println(snap.Fingerprint)
	return nil
}

func cmdGen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	privArg := fs.String("priv", "", "国密 SM2 私钥字符串或文件路径（必填）")
	algStr := fs.String("alg", "", "可选：显式指定算法（sm2）")
	target := fs.String("target", "", "绑定的机器码或自定义 ID；填 auto 自动采集本机指纹；留空为通用不绑机授权")
	product := fs.String("product", "", "产品标识")
	subject := fs.String("subject", "", "客户或组织名称")
	edition := fs.String("edition", "enterprise", "版本名（如 enterprise/pro/trial）")
	licenseID := fs.String("id", "", "自定义授权编号（默认自动生成）")
	trial := fs.Bool("trial", false, "签发试用版（默认为正式版 official=true）")
	permanent := fs.Bool("permanent", false, "永久授权（ExpiresAt = -1）")
	days := fs.Int("days", 0, "有效天数（例如 30、365）")
	expireStr := fs.String("expire", "", "到期时间（支持 YYYY-MM-DD 或 RFC3339）")
	featuresStr := fs.String("features", "*", "授权功能列表，逗号分隔，* 表示全功能")
	outPath := fs.String("out", "", "授权码输出文件；留空输出到标准输出")

	var limitsFlags multiFlag
	var metaFlags multiFlag
	fs.Var(&limitsFlags, "limit", "配额限制，格式 key=val（val=-1 表示无限），可重复指定")
	fs.Var(&metaFlags, "meta", "扩展元数据，格式 key=val，可重复指定")
	_ = fs.Parse(args)

	if *privArg == "" {
		return errors.New("必须指定 --priv（私钥字符串或文件路径）")
	}
	privRaw, err := readStringOrFile(*privArg)
	if err != nil {
		return err
	}
	var privKey *pinelicense.PrivateKey
	if *algStr != "" {
		alg, err := pinelicense.ParseAlgorithm(*algStr)
		if err != nil {
			return err
		}
		privKey, err = pinelicense.ParsePrivateKeyWithAlgorithm(privRaw, alg)
		if err != nil {
			return err
		}
	} else {
		privKey, err = pinelicense.ParsePrivateKey(privRaw)
		if err != nil {
			return err
		}
	}

	targetID := *target
	if strings.EqualFold(targetID, "auto") {
		targetID, err = pinelicense.MachineIDWithAlgorithm(privKey.Algorithm())
		if err != nil {
			return err
		}
	}

	req := pinelicense.IssueRequest{
		TargetID:  targetID,
		LicenseID: *licenseID,
		Product:   *product,
		Subject:   *subject,
		Edition:   *edition,
		Official:  !*trial,
		Permanent: *permanent,
	}

	if !*permanent {
		switch {
		case *expireStr != "":
			t, err := parseExpireTime(*expireStr)
			if err != nil {
				return err
			}
			req.ExpiresAt = t
		case *days > 0:
			req.ValidFor = time.Duration(*days) * 24 * time.Hour
		default:
			return errors.New("请指定有效期：--permanent、--days <天数> 或 --expire <日期>")
		}
	}

	if strings.TrimSpace(*featuresStr) != "" {
		for _, f := range strings.Split(*featuresStr, ",") {
			f = strings.TrimSpace(f)
			if f != "" {
				req.Features = append(req.Features, f)
			}
		}
	}

	if len(limitsFlags) > 0 {
		req.Limits = make(map[string]int64, len(limitsFlags))
		for _, kv := range limitsFlags {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || strings.TrimSpace(k) == "" {
				return fmt.Errorf("无效的 --limit 参数 %q，期望格式 key=int64", kv)
			}
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return fmt.Errorf("无效的 --limit 数值 %q: %w", kv, err)
			}
			req.Limits[strings.TrimSpace(k)] = n
		}
	}

	if len(metaFlags) > 0 {
		req.Metadata = make(map[string]string, len(metaFlags))
		for _, kv := range metaFlags {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || strings.TrimSpace(k) == "" {
				return fmt.Errorf("无效的 --meta 参数 %q，期望格式 key=val", kv)
			}
			req.Metadata[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	code, lic, err := pinelicense.Issue(privKey, req)
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(code+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("licenseId=%s bound=%v target=%q expires=%s codeLen=%d out=%s\n",
			lic.LicenseID, lic.Bound, targetID, formatExpires(lic), len(code), *outPath)
	} else {
		fmt.Println(code)
	}
	return nil
}

func cmdParse(args []string) error {
	fs := flag.NewFlagSet("parse", flag.ExitOnError)
	filePath := fs.String("file", "", "从文件读取授权码")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	_ = fs.Parse(args)

	code, err := readCodeArg(*filePath, fs.Args())
	if err != nil {
		return err
	}

	lic, err := pinelicense.InspectCode(code)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(lic)
	}
	printLicense(lic)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubArg := fs.String("pub", "", "国密 SM2 公钥字符串或文件路径（必填）")
	target := fs.String("target", "auto", "绑定的机器码或自定义 ID；auto 表示本机指纹")
	product := fs.String("product", "", "期望的产品标识")
	filePath := fs.String("file", "", "从文件读取授权码")
	_ = fs.Parse(args)

	if *pubArg == "" {
		return errors.New("必须指定 --pub（公钥字符串或文件路径）")
	}
	pubRaw, err := readStringOrFile(*pubArg)
	if err != nil {
		return err
	}
	pubKey, err := pinelicense.ParsePublicKey(pubRaw)
	if err != nil {
		return err
	}

	code, err := readCodeArg(*filePath, fs.Args())
	if err != nil {
		return err
	}

	targetID := *target
	if strings.EqualFold(targetID, "auto") {
		targetID, err = pinelicense.MachineIDWithAlgorithm(pubKey.Algorithm())
		if err != nil {
			return err
		}
	}

	lic, err := pinelicense.VerifyCodeAt(pubKey, targetID, *product, code, time.Now())
	if err != nil {
		if lic != nil {
			printLicense(lic)
			fmt.Println("---")
		}
		return fmt.Errorf("校验失败: %w", err)
	}

	fmt.Println("状态           = VALID（验签通过且在授权期内）")
	printLicense(lic)
	return nil
}

func cmdSelftest() error {
	sample := []byte{0x00, 0x00, 0x01, 0x02, 0xFE, 0xFF, 0x42, 0x99}
	b58 := pinelicense.Base58Encode(sample)
	dec, err := pinelicense.Base58Decode(b58)
	if err != nil || string(dec) != string(sample) {
		return errors.New("base58 往返校验失败")
	}

	for _, alg := range []pinelicense.Algorithm{pinelicense.AlgSM2} {
		kp, err := pinelicense.GenerateKeyPairWithAlgorithm(alg)
		if err != nil {
			return err
		}
		mid, err := pinelicense.MachineIDWithAlgorithm(alg)
		if err != nil {
			return err
		}

		code, lic, err := pinelicense.Issue(kp.PrivateKey, pinelicense.IssueRequest{
			TargetID:  mid,
			Product:   "selftest-app",
			Subject:   "Selftest Corp",
			Edition:   "enterprise",
			Official:  true,
			Permanent: true,
			Features:  []string{"*"},
			Limits:    map[string]int64{"ips": pinelicense.Unlimited, "users": 100},
		})
		if err != nil {
			return err
		}

		verified, err := pinelicense.VerifyCodeAt(kp.PublicKey, mid, "selftest-app", code, time.Now())
		if err != nil {
			return fmt.Errorf("[%s] 容器往返验签失败: %w", alg, err)
		}
		if !verified.IsPermanent() || verified.LicenseID != lic.LicenseID || verified.Algorithm != alg {
			return fmt.Errorf("[%s] 验签后载荷字段不符", alg)
		}

		if _, err := pinelicense.VerifyCode(kp.PublicKey, "WRONG-MACHINE-ID", "selftest-app", code); !errors.Is(err, pinelicense.ErrTargetMismatch) {
			return fmt.Errorf("[%s] 设备不匹配检测异常: %v", alg, err)
		}

		tampered := code[:len(code)-2] + "11"
		if tampered == code {
			tampered = code[:len(code)-2] + "22"
		}
		if _, err := pinelicense.VerifyCode(kp.PublicKey, mid, "selftest-app", tampered); err == nil {
			return fmt.Errorf("[%s] 篡改检测未生效", alg)
		}

		fmt.Printf("ok alg=%s machineId=%s licenseId=%s codeLen=%d\n", alg, mid, verified.LicenseID, len(code))
	}
	return nil
}

func readStringOrFile(arg string) (string, error) {
	if st, err := os.Stat(arg); err == nil && !st.IsDir() {
		b, err := os.ReadFile(arg)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(arg), nil
}

func readCodeArg(filePath string, rest []string) (string, error) {
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if len(rest) == 0 {
		return "", errors.New("请提供授权码参数或 --file <路径>")
	}
	return rest[0], nil
}

func parseExpireTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		// 当天 23:59:59 到期
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("无法解析到期时间 %q（请使用 YYYY-MM-DD 或 RFC3339）", s)
}

func formatExpires(lic *pinelicense.License) string {
	if lic.IsPermanent() {
		return "unlimited (永久)"
	}
	return lic.ExpiresTime().Local().Format(time.RFC3339)
}

func printLicense(lic *pinelicense.License) {
	fmt.Printf("licenseId      = %s\n", lic.LicenseID)
	fmt.Printf("version        = %d\n", lic.Version)
	fmt.Printf("algorithm      = %s\n", lic.Algorithm)
	fmt.Printf("product        = %s\n", lic.Product)
	fmt.Printf("subject        = %s\n", lic.Subject)
	fmt.Printf("edition        = %s\n", lic.Edition)
	fmt.Printf("official       = %v\n", lic.Official)
	fmt.Printf("bound          = %v (tag=%s)\n", lic.Bound, lic.BindingTag)
	fmt.Printf("issuedAt       = %s\n", lic.IssuedTime().Local().Format(time.RFC3339))
	if lic.NotBefore > 0 {
		fmt.Printf("notBefore      = %s\n", time.Unix(lic.NotBefore, 0).Local().Format(time.RFC3339))
	}
	fmt.Printf("expiresAt      = %s\n", formatExpires(lic))
	fmt.Printf("features       = %v\n", lic.Features)
	fmt.Printf("limits         = %v\n", lic.Limits)
	if len(lic.Metadata) > 0 {
		fmt.Printf("metadata       = %v\n", lic.Metadata)
	}
}
