package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime" // 添加 runtime 包导入

	tea "github.com/charmbracelet/bubbletea"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/wux1an/wxapkg/util"
)

// 在文件开头添加programName变量定义
// var programName = filepath.Base(os.Args[0])
var scanCmd = &cobra.Command{
	Use:     "scan",
	Short:   "Scan the wechat mini program",
	Example: "  " + programName + " scan -r \"D:\\WeChat Files\\Applet\\wx12345678901234\"",
	Run: func(cmd *cobra.Command, args []string) {
		// 小程序的路径 root 也就是 defaultRoot
		root, err := cmd.Flags().GetString("root")
		// debug
		// color.Yellow("[调试] 从命令行参数获取的root值: %s", root)
		if err != nil {
			color.Red("%v", err)
			return
		}

		// 如果没有指定路径，则获取默认路径
		if root == "" {
			// 修改函数返回值以获取 pathType
			// 先声明 pathType 变量，然后使用=赋值给已存在的 root 变量
			var pathType string
			root, pathType = getDefaultWeChatAppletPath()
			color.Green("成功获取到 %s 小程序的路径为: %s", pathType, root)
		}

		// debug
		// color.Yellow("[调试] 获取到的默认路径root值: %s", root)

		// 匹配 wxid 的表达式
		var regAppId = regexp.MustCompile(`(wx[0-9a-f]{16})`)

		// 获取 defaultRoot 下的所有文件夹
		var files []os.DirEntry
		if files, err = os.ReadDir(root); err != nil {
			color.Red("%v", err)
			return
		}

		// 遍历小程序的信息，存储到 wxidInfos 中
		var wxidInfos = make([]util.WxidInfo, 0, len(files))
		for _, file := range files {
			if !file.IsDir() || !regAppId.MatchString(file.Name()) {
				continue
			}

			var wxid = regAppId.FindStringSubmatch(file.Name())[1]

			// 查询对应 wxid 的小程序的信息，请求包信息
			// POST /api/weapp/info/ HTTP/1.1
			// Host: kainy.cn
			// User-Agent: [随机生成的User-Agent]
			// Content-Type: application/json;charset=utf-8
			// Content-Length: [实际内容长度]

			// {"appid":"[wxid值]"}
			info, err := util.WxidQuery.Query(wxid)
			info.Location = filepath.Join(root, file.Name())
			info.Wxid = wxid
			if err != nil {
				info.Error = fmt.Sprintf("%v", err)
			}

			wxidInfos = append(wxidInfos, info)
		}

		// 最后显示查询到的所有小程序的信息
		var tui = newScanTui(wxidInfos)
		if _, err := tea.NewProgram(tui, tea.WithAltScreen()).Run(); err != nil {
			color.Red("Error running program: %v", err)
			os.Exit(1)
		}

		if tui.selected == nil {
			return
		}

		// 当用户选择回车之后，对对应的小程序进行 unpack
		output := tui.selected.Wxid
		_ = unpackCmd.Flags().Set("root", tui.selected.Location)
		_ = unpackCmd.Flags().Set("output", output)
		detailFilePath := filepath.Join(output, "detail.json")
		unpackCmd.Run(unpackCmd, []string{"detailFilePath", detailFilePath})
		_ = os.WriteFile(detailFilePath, []byte(tui.selected.Json()), 0600)

		// 解包完成后，进行敏感信息扫描
		color.Green("开始进行敏感信息扫描...")
		resultFilePath := filepath.Join(output, "result.json")
		// 使用 wxid 作为 AppID
		scanner := util.NewSensitiveScanner(output, resultFilePath, tui.selected.Wxid)
		if err := scanner.Scan(); err != nil {
			color.Red("敏感信息扫描失败: %v", err)
		} else {
			color.Green("敏感信息扫描完成！结果已保存到: %s", resultFilePath)
		}
	},
}

// getDefaultWeChatAppletPath 获取微信小程序的默认路径
// 兼容 Windows 和 Mac 系统下的 v3 和 v4 版本
func getDefaultWeChatAppletPath() (string, string) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		panic("无法获取用户主目录: " + err.Error())
	}

	var detectedPath string
	var pathType string

	// 检测系统类型
	switch runtime.GOOS {
	case "windows":
		// Windows v3 默认路径
		v3Path := filepath.Join(homeDir, "Documents", "WeChat Files", "Applet")
		if _, err := os.Stat(v3Path); err == nil {
			detectedPath = v3Path
			pathType = "windows v3"
		}

		// Windows v4 路径
		if detectedPath == "" {
			v4Path := filepath.Join(homeDir, "AppData", "Roaming", "Tencent", "xwechat", "radium", "Applet", "packages")
			if _, err := os.Stat(v4Path); err == nil {
				detectedPath = v4Path
				pathType = "windows v4"
			}
		}

	case "darwin": // macOS
		// macOS v3 路径
		v3Path := filepath.Join(homeDir, "Library", "Containers", "com.tencent.xinWeChat", "Data", ".wxapplet", "packages")
		if _, err := os.Stat(v3Path); err == nil {
			detectedPath = v3Path
			pathType = "macOS v3"
		}

		// macOS v4 路径
		if detectedPath == "" {
			v4Path := filepath.Join(homeDir, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "app_data", "radium", "Applet", "packages")
			if _, err := os.Stat(v4Path); err == nil {
				detectedPath = v4Path
				pathType = "macOS v4"
			}
		}

	default:
		panic("不支持的操作系统: " + runtime.GOOS)
	}

	if detectedPath == "" {
		panic("未找到微信小程序默认路径\n请使用 -r 或 --root 参数手动指定小程序路径")
	}

	// color.Green("成功获取到 %s 小程序的路径为: %s", pathType, detectedPath)
	// 返回检测到的路径和类型
	return detectedPath, pathType
}

func init() {
	RootCmd.AddCommand(scanCmd)

	// 获取微信小程序路径
	// var homeDir, _ = os.UserHomeDir()
	// var defaultRoot = filepath.Join(homeDir, "Documents/WeChat Files/Applet")

	// 获取微信小程序默认路径
	// var defaultRoot = getDefaultWeChatAppletPath()

	scanCmd.Flags().StringP("root", "r", "", "the mini app path")
}
