package server

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// encoding/json 默认用后值覆盖同名字段，重复的 0 会让已设置的限额失效。
type taskTokenValue struct {
	json.RawMessage
}

func (v *taskTokenValue) UnmarshalJSON(data []byte) error {
	if v.RawMessage != nil {
		return errors.New("Token 上限字段不能重复")
	}
	return v.RawMessage.UnmarshalJSON(data)
}

// 区分省略、显式 0 和无效输入，避免解析失败时意外创建不限额任务。
type taskTokenLimitInput struct {
	TokenLimit  taskTokenValue `json:"token_limit,omitzero"`
	TokenLimitM taskTokenValue `json:"token_limit_m,omitzero"`
}

func (in taskTokenLimitInput) tokens() (int64, error) {
	limit, millions := in.TokenLimit.RawMessage, in.TokenLimitM.RawMessage
	if millions != nil {
		if limit != nil {
			return 0, errors.New("token_limit 和 token_limit_m 只能填写一个")
		}
		return tokensFromMillions(millions)
	}
	if limit == nil {
		return 0, nil
	}
	var tokens int64
	if string(limit) == "null" || json.Unmarshal(limit, &tokens) != nil || !validTaskTokenLimit(tokens) {
		return 0, errors.New("Token 上限须为 0 到 9007199254740991 之间的整数")
	}
	return tokens, nil
}

// 与网页 tokensFromMillions 使用相同的十进制移位规则。先转 float64 会把很小的
// 正额度舍入为不限额，也会让整 Token 边界附近的数值多算或少算一个。
func tokensFromMillions(raw json.RawMessage) (int64, error) {
	invalid := errors.New("token_limit_m 须为非负数字，换算后不得超过 9007199254740991 个 Token")
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' || !json.Valid(raw) {
		return 0, invalid
	}
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(string(raw)), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return 0, nil
	}
	places := int64(len(digits)-len(fraction)) + 6
	if hasExponent {
		exp, err := strconv.ParseInt(exponent, 10, 64)
		if err != nil || exp < -maxExactTaskTokens || exp > maxExactTaskTokens {
			return 0, invalid
		}
		places += exp
	}
	if places <= 0 {
		return 1, nil
	}
	if places > int64(len(strconv.FormatInt(maxExactTaskTokens, 10))) {
		return 0, invalid
	}
	if int(places) > len(digits) {
		digits += strings.Repeat("0", int(places)-len(digits))
	}
	tokens, err := strconv.ParseInt(digits[:places], 10, 64)
	if err != nil {
		return 0, invalid
	}
	if strings.Trim(digits[places:], "0") != "" {
		tokens++
	}
	if !validTaskTokenLimit(tokens) {
		return 0, invalid
	}
	return tokens, nil
}
