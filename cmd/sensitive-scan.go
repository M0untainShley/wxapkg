package cmd

import (
	"os"
	"path/filepath"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/wux1an/wxapkg/util"
)

var sensitiveScanCmd = &cobra.Command{
	Use:     "sensitive-scan",
	Short:   "Scan for sensitive information in files",
	Example: "  " + programName + " sensitive-scan -d /path/to/scan -o result.json",
	Run: func(cmd *cobra.Command, args []string) {
		// 获取扫描目录
		scanDir, err := cmd.Flags().GetString("directory")
		if err != nil {
			color.Red("获取目录参数失败: %v", err)
			return
		}

		// 获取输出文件
		outputFile, err := cmd.Flags().GetString("output")
		if err != nil {
			color.Red("获取输出文件参数失败: %v", err)
			return
		}

		// 获取AppID
		appID, err := cmd.Flags().GetString("appid")
		if err != nil {
			color.Red("获取AppID参数失败: %v", err)
			return
		}

		// 验证目录是否存在
		if _, err := os.Stat(scanDir); os.IsNotExist(err) {
			color.Red("目录不存在: %s", scanDir)
			return
		}

		// 确保输出目录存在
		outputDir := filepath.Dir(outputFile)
		if outputDir != "." {
			if err := os.MkdirAll(outputDir, 0755); err != nil {
				color.Red("创建输出目录失败: %v", err)
				return
			}
		}

		color.Green("开始扫描目录: %s", scanDir)
		color.Green("输出文件: %s", outputFile)
		color.Green("AppID: %s", appID)

		// 创建扫描器实例
		scanner := util.NewSensitiveScanner(scanDir, outputFile, appID)

		// 执行扫描
		if err := scanner.Scan(); err != nil {
			color.Red("扫描失败: %v", err)
			return
		}

		color.Green("扫描完成！结果已保存到: %s", outputFile)
	},
}

func init() {
	RootCmd.AddCommand(sensitiveScanCmd)

	// 设置命令行参数
	sensitiveScanCmd.Flags().StringP("directory", "d", "", "directory to scan for sensitive information (required)")
	sensitiveScanCmd.MarkFlagRequired("directory")
	sensitiveScanCmd.Flags().StringP("output", "o", "result.json", "output JSON file path")
	sensitiveScanCmd.Flags().StringP("appid", "a", "1", "application ID for the result file")
}
