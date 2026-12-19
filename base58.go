package pinelicense

import (
	"errors"
	"math/big"
)

// base58Alphabet 使用标准 Bitcoin Base58 字母表（去除易混淆字符 0/O/I/l）。
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var (
	base58Index [256]int8
	bigRadix    = big.NewInt(58)
	bigZero     = big.NewInt(0)
)

func init() {
	for i := range base58Index {
		base58Index[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		base58Index[base58Alphabet[i]] = int8(i)
	}
}

// Base58Encode 将原始字节编码为紧凑的 Base58 字符串。
func Base58Encode(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	n := new(big.Int).SetBytes(raw)
	mod := new(big.Int)
	out := make([]byte, 0, len(raw)*138/100+1)

	for n.Cmp(bigZero) > 0 {
		n.DivMod(n, bigRadix, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}

	for _, b := range raw {
		if b != 0 {
			break
		}
		out = append(out, base58Alphabet[0])
	}

	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// Base58Decode 将 Base58 字符串解码为原始字节。
func Base58Decode(text string) ([]byte, error) {
	if len(text) == 0 {
		return nil, errors.New("pinelicense: empty base58 input")
	}

	n := new(big.Int)
	for i := 0; i < len(text); i++ {
		c := text[i]
		val := base58Index[c]
		if val < 0 {
			return nil, errors.New("pinelicense: invalid base58 character")
		}
		n.Mul(n, bigRadix)
		n.Add(n, big.NewInt(int64(val)))
	}

	pad := 0
	for i := 0; i < len(text) && text[i] == base58Alphabet[0]; i++ {
		pad++
	}

	body := n.Bytes()
	out := make([]byte, pad+len(body))
	copy(out[pad:], body)
	return out, nil
}
