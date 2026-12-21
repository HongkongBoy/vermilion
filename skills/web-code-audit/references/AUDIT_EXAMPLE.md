# URI 审计: POST Admin/Other/add

## 基本信息
| 项目 | 值 |
|------|-----|
| URI-ID | ADM-402 |
| 请求方法 | POST |
| 入口文件:行号 | application\admin\controller\Other.php:85 |
| 入口函数 | add() |
| 鉴权要求 | 需登录(Base控制器_initialize) |
| 审计结论 | 发现漏洞 |

## 参数分析
| 参数名 | 来源 | 类型 | 校验方式 | 可控性 |
|--------|------|------|----------|--------|
| title | POST Body | string | ThinkPHP input()+default_filter(仅htmlspecialchars) | 完全可控 |
| is_remote | POST Body | int | 三元运算符默认值 | 完全可控 |
| litpic_remote | POST Body | string(URL) | ThinkPHP input()+default_filter(仅htmlspecialchars) | 完全可控 |
| litpic_local | POST Body | string(路径) | ThinkPHP input()+default_filter(仅htmlspecialchars) | 完全可控 |
| sort_order | POST Body | int | 代码硬编码=100, 然后array_merge可能被$post覆盖 | 可覆盖 |
| pid | POST Body | int | 无校验 | 完全可控 |

## 调用链
```
[入口] HTTP POST /admin/Other/add → application\admin\controller\Other.php:85
  ↓ 参数: title, is_remote, litpic_remote, litpic_local, sort_order, pid 等(POST Body)
  ↓ 鉴权: Base::_initialize() → admin\controller\Base.php:47 (需登录, role_id≥0)
[L1] add() 内 input('post.') 获取全部POST参数 → Other.php:90
  ↓ 过滤: admin/config.php:37 default_filter='htmlspecialchars' (仅XSS防护, 无strip_sql)
  ↓ 数据: $data = array_merge($post, $newData) 合并用户参数与系统参数 → Other.php:106
[SINK] Db::name('ad')->insertGetId($data) → Other.php:107 (SQL INSERT)
  ↓ ThinkPHP\think\db\Query::insertGetId → vendor内Query构建器
  ↓ 防护: ThinkPHP QueryBuilder 自动参数化 (PDO prepare/execute)
```

## 发现漏洞

### 任意字段覆盖 — sort_order被用户输入覆盖

sort_order在代码中硬编码为100（第102行），但随后通过 `array_merge($post, $newData)` 被用户传入的sort_order覆盖（第106行），导致用户可控制排序值，可能破坏业务逻辑。

- **严重等级**: MEDIUM
- **漏洞类型**: 业务逻辑/Mass Assignment
- **位置**: application\admin\controller\Other.php:106
- **PoC**: 
  ```
  POST /admin/Other/add HTTP/1.1
  Host: target.com
  Content-Type: application/x-www-form-urlencoded
  Cookie: PHPSESSID=<有效登录会话>

  title=test&pid=1&sort_order=1&is_remote=0
  ```
- **修复建议**: 在array_merge后显式unset($data['sort_order']), 或使用白名单方式提取允许的字段

### SQL注入防御降级 — admin模块未启用strip_sql过滤

admin模块的config.php将default_filter覆盖为`htmlspecialchars`，丢弃了全局配置中的`strip_sql`过滤。虽然当前使用了QueryBuilder参数化查询，但若后续代码使用`Db::query()`拼接SQL，则无任何防护。

- **严重等级**: LOW
- **漏洞类型**: 安全配置/SQL注入防御降级
- **位置**: application\admin\config.php:37
- **PoC**: 
  ```
  POST /admin/Other/add HTTP/1.1
  Host: target.com
  Content-Type: application/x-www-form-urlencoded
  Cookie: PHPSESSID=<有效登录会话>

  title=' OR '1'='1&pid=1
  ```
  说明：在未启用strip_sql的场景下，若代码有SQL拼接，此payload可触发SQL注入。
- **修复建议**: admin模块default_filter增加strip_sql,改为'strip_sql,htmlspecialchars'

## 安全控制评估
| 认证检查 | 鉴权检查 | 输入校验 | 输出编码 | SQL参数化 | 异常处理 |
|----------|----------|----------|----------|-----------|----------|
| ✅ Base登录校验 | ✅ role权限检查 | ⚠️ 仅htmlspecialchars,缺strip_sql | ✅ ThinkPHP模板默认转义 | ✅ QueryBuilder参数化 | ⚠️ 仅成功/失败提示,无日志 |

## 审计结论
- 整体风险: 中
- 发现漏洞数: 2

---

# URI 审计: GET Admin/Other/index

## 基本信息
| 项目 | 值 |
|------|-----|
| URI-ID | ADM-401 |
| 请求方法 | GET |
| 入口文件:行号 | application\admin\controller\Other.php:37 |
| 入口函数 | index() |
| 鉴权要求 | 需登录(Base控制器_initialize) |
| 审计结论 | 安全 |

## 参数分析
| 参数名 | 来源 | 类型 | 校验方式 | 可控性 |
|--------|------|------|----------|--------|
| keywords | Query String | string | input('keywords/s') 强制转为string+htmlspecialchars | 完全可控 |
| pid | Query String | int | input('param.pid/d') 强制转为int | 完全可控(仅数字) |
| page | Query String | int | 分页类自动处理 | 完全可控(仅数字) |

## 调用链
```
[入口] HTTP GET /admin/Other/index → application\admin\controller\Other.php:37
  ↓ 参数: keywords(Query), pid(Query)
  ↓ 鉴权: Base::_initialize() → admin\controller\Base.php:47
[L1] index() 内 input('get.') 获取GET参数 → Other.php:40
[L2] input('keywords/s') 获取搜索关键词 → Other.php:42
[L3] Db::name('ad')->alias('a')->where($condition) 构建查询 → Other.php:59-62
  ↓ 条件: $condition['a.title'] = array('LIKE', "%{$keywords}%") → 数组传参,QueryBuilder参数化
[SINK] Dog::name('ad')->select() → Other.php:62 (SQL SELECT by QueryBuilder)
  ↓ 防护: ThinkPHP QueryBuilder 数组传参自动参数化
  ↓ 输出: $this->assign('list', $list) → fetch() 模板渲染 → Other.php:72-79
```

## 发现漏洞
无发现。

说明: keywords参数通过input()过滤器获得htmlspecialchars保护, QueryBuilder使用数组传参实现参数化查询, 模板引擎默认转义输出。无SQL注入、XSS或其他安全风险。

## 安全控制评估
| 认证检查 | 鉴权检查 | 输入校验 | 输出编码 | SQL参数化 | 异常处理 |
|----------|----------|----------|----------|-----------|----------|
| ✅ Base登录校验 | ✅ role权限检查 | ✅ input强制类型词+htmlspecialchars | ✅ ThinkPHP模板默认转义 | ✅ 数组传参自动参数化 | ⚠️ 无异常捕获 |

## 审计结论
- 整体风险: 安全
- 发现漏洞数: 0
