/**
 * app-config.ts：应用级静态配置（名称、版本、版权、meta 信息）。
 * 主要函数/类型：
 *   - APP_CONFIG：聚合应用配置常量
 */
import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "重明战队",
  version: packageJson.version,
  copyright: `© ${currentYear}, 重明战队.`,
  meta: {
    title: "重明战队自动化渗透测试工具",
    description: "重明战队自动化渗透测试工具",
  },
};
