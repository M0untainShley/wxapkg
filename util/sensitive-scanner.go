package util

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// SensitiveScanner 敏感文件扫描器
type SensitiveScanner struct {
	RootDir    string
	ResultFile string
	AppID      string
}

// ScanResult 扫描结果
type ScanResult struct {
	AppID      string   `json:"appId"`
	API        []string `json:"api"`
	URL        []string `json:"url"`
	JDBC       []string `json:"jdbc"`
	Path       []string `json:"path"`
	Linkfind   []string `json:"linkfind"`
	Sensitive  []string `json:"sensitive"`
	Username   []string `json:"username"`
	Password   []string `json:"password"`
	AKSK       []string `json:"aksk"`
	Email      []string `json:"email"`
	IDCard     []string `json:"idcard"`
	Phone      []string `json:"phone"`
	InternalIP []string `json:"internalip"`
	MAC        []string `json:"mac"`
}

// NewSensitiveScanner 创建新的扫描器实例
func NewSensitiveScanner(rootDir, resultFile, appID string) *SensitiveScanner {
	return &SensitiveScanner{
		RootDir:    rootDir,
		ResultFile: resultFile,
		AppID:      appID,
	}
}

// Scan 执行扫描
func (s *SensitiveScanner) Scan() error {
	result := &ScanResult{
		AppID: s.AppID,
		API:   []string{},
		URL:   []string{},
		JDBC:  []string{},
		Path:  []string{},
	}

	// 递归扫描目录
	err := filepath.Walk(s.RootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// 跳过目录
		if info.IsDir() {
			return nil
		}

		// 读取文件内容
		content, err := os.ReadFile(path)
		if err != nil {
			return nil // 跳过无法读取的文件
		}

		// 提取敏感信息
		s.extractSensitiveInfo(string(content), result)

		return nil
	})

	if err != nil {
		return err
	}

	// 去重结果
	result.API = s.removeDuplicates(result.API)
	result.URL = s.removeDuplicates(result.URL)
	result.Path = s.removeDuplicates(result.Path)
	result.JDBC = s.removeDuplicates(result.JDBC)
	result.Linkfind = s.removeDuplicates(result.Linkfind)
	result.Sensitive = s.removeDuplicates(result.Sensitive)
	result.Username = s.removeDuplicates(result.Username)
	result.Password = s.removeDuplicates(result.Password)
	result.AKSK = s.removeDuplicates(result.AKSK)
	result.Email = s.removeDuplicates(result.Email)
	result.IDCard = s.removeDuplicates(result.IDCard)
	result.Phone = s.removeDuplicates(result.Phone)
	result.InternalIP = s.removeDuplicates(result.InternalIP)
	result.MAC = s.removeDuplicates(result.MAC)

	// 保存结果到JSON文件
	return s.saveResult(result)
}

// extractSensitiveInfo 从文本内容中提取敏感信息
func (s *SensitiveScanner) extractSensitiveInfo(content string, result *ScanResult) {
	// 匹配URL (http/https协议，支持中文字符)
	urlRegex := regexp.MustCompile(`(https?://[-A-Za-z0-9+&@#/%?=~_|!:,.;\p{Han}]+[-A-Za-z0-9+&@#/%=~_|])`)
	urls := urlRegex.FindAllString(content, -1)
	result.URL = append(result.URL, urls...)

	// 匹配JDBC连接字符串
	jdbcRegex := regexp.MustCompile(`(jdbc:[a-z:]+://[a-z0-9\.\-_:;=/@?,&]+)`)
	jdbcs := jdbcRegex.FindAllString(content, -1)
	result.JDBC = append(result.JDBC, jdbcs...)

	// 匹配API路径 (以/开头的路径)
	apiRegex := regexp.MustCompile(`(?m)(?:^|\s)(/[\w\-./]+)(?:\s|$|[,;])`)
	apis := apiRegex.FindAllStringSubmatch(content, -1)
	for _, match := range apis {
		if len(match) > 1 {
			result.API = append(result.API, strings.TrimSpace(match[1]))
		}
	}

	// 匹配文件系统路径 (Unix和Windows路径)
	pathRegex := regexp.MustCompile(`(?m)(?:^|\s)((?:/[\\\w\-\.]+)+|(?:[A-Za-z]:[\\/][\\\w\-\.]+))(?:\s|$|[,;])`)
	paths := pathRegex.FindAllStringSubmatch(content, -1)
	for _, match := range paths {
		if len(match) > 1 {
			cleanPath := strings.TrimSpace(match[1])
			// 过滤掉太短的路径和常见的非路径字符串
			if len(cleanPath) > 2 && !s.isCommonNonPath(cleanPath) {
				result.Path = append(result.Path, cleanPath)
			}
		}
	}

	// 匹配Linkfinder敏感信息
	linkfindRegex := regexp.MustCompile(`(?:"|')(((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,})|((?:/|\.\./|\./)[^"'><,;|*()(%%$^/\\\[\]][^"'><,;|()]{1,})|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{3,}(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-]{1,}\.(?:\w)(?:[\?|#][^"|']{0,}|)))(?:"|')`)
	linkfinds := linkfindRegex.FindAllString(content, -1)
	result.Linkfind = append(result.Linkfind, linkfinds...)

	// 匹配敏感字段 (key, secret, token, config, auth, access, admin)
	sensitiveRegex := regexp.MustCompile(`((\[)?('|")?([\w]{0,10})((key)|(secret)|(token)|(config)|(auth)|(access)|(admin))([\w]{0,10})('|")?(\])?(|)(:|=)( |)('|")(.*?)('|")(|,))`)
	sensitives := sensitiveRegex.FindAllString(content, -1)
	result.Sensitive = append(result.Sensitive, sensitives...)

	// 匹配用户名字段
	usernameRegex := regexp.MustCompile(`((|'|")(|[\w]{1,10})(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator))))(|[\w]{1,10})(|'|")(:|=)(|)('|")(.*?)('|")(|,))`)
	usernames := usernameRegex.FindAllString(content, -1)
	result.Username = append(result.Username, usernames...)

	// 匹配密码字段
	passwordRegex := regexp.MustCompile(`(|'|")(|[\w]{1,10})([p](ass|wd|asswd|assword))(|[\w]{1,10})(|'|")(:|=)(|)('|")(.*?)('|")(|,)`)
	passwords := passwordRegex.FindAllString(content, -1)
	result.Password = append(result.Password, passwords...)

	// 匹配AKSK (Access Key Secret)
	akskRegex := regexp.MustCompile(`(((access)(|-|_)(key)(|-|_)(id|secret))|(LTAI[a-z0-9]{12,20}))`)
	aksks := akskRegex.FindAllString(content, -1)
	result.AKSK = append(result.AKSK, aksks...)

	// 匹配邮箱地址
	emailRegex := regexp.MustCompile(`([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})`)
	emails := emailRegex.FindAllString(content, -1)
	result.Email = append(result.Email, emails...)

	// 匹配身份证号码
	idcardRegex := regexp.MustCompile(`[^0-9]((\d{8}(0\d|10|11|12)([0-2]\d|30|31)\d{3}$)|(\d{6}(18|19|20)\d{2}(0[1-9]|10|11|12)([0-2]\d|30|31)\d{3}(\d|X|x)))[^0-9]`)
	idcards := idcardRegex.FindAllString(content, -1)
	result.IDCard = append(result.IDCard, idcards...)

	// 匹配手机号码
	phoneRegex := regexp.MustCompile(`[^\w]((?:(?:\+|00)86)?1(?:(?:3[\d])|(?:4[5-79])|(?:5[0-35-9])|(?:6[5-7])|(?:7[0-8])|(?:8[\d])|(?:9[189]))\d{8})[^\w]`)
	phones := phoneRegex.FindAllString(content, -1)
	result.Phone = append(result.Phone, phones...)

	// 匹配内网IP地址
	internalIPRegex := regexp.MustCompile(`[^0-9]((127\.0\.0\.1)|(10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(172\.((1[6-9])|(2\d)|(3[01]))\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))`)
	internalIPs := internalIPRegex.FindAllString(content, -1)
	result.InternalIP = append(result.InternalIP, internalIPs...)

	// 匹配MAC地址
	macRegex := regexp.MustCompile(`(^([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})|[^a-zA-Z0-9]([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5}))`)
	macs := macRegex.FindAllString(content, -1)
	result.MAC = append(result.MAC, macs...)
}

// isCommonNonPath 检查是否是常见的非路径字符串
func (s *SensitiveScanner) isCommonNonPath(str string) bool {
	commonNonPaths := []string{
		"/dev/null",
		"/dev/zero",
		"/dev/random",
		"/dev/urandom",
		"/dev/stdin",
		"/dev/stdout",
		"/dev/stderr",
		"/etc/hosts",
		"/etc/passwd",
		"/etc/group",
		"/proc/",
		"/sys/",
		"/tmp/",
		"/var/",
	}

	for _, nonPath := range commonNonPaths {
		if strings.HasPrefix(str, nonPath) {
			return true
		}
	}
	return false
}

// removeDuplicates 去除切片中的重复元素
func (s *SensitiveScanner) removeDuplicates(slice []string) []string {
	seen := make(map[string]bool)
	result := []string{}

	for _, item := range slice {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}

	return result
}

// saveResult 保存扫描结果到JSON文件
func (s *SensitiveScanner) saveResult(result *ScanResult) error {
	jsonData, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(s.ResultFile, jsonData, 0644)
}
