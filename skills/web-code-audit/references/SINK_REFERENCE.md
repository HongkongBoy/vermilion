# 跨语言 Sink 函数参考

按漏洞类型和编程语言列出危险函数/Sink，供审计时对照参考。

## SQL 注入

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `Statement.executeQuery(sql)` `Statement.executeUpdate(sql)` `MyBatis ${}` `Hibernate createQuery(hql拼接)` `jdbcTemplate.query(sql)` `String sql = "..." + input` |
| PHP | `mysqli_query(sql)` `$pdo->query(sql)` `$pdo->exec(sql)` `$pdo->prepare(拼接sql)` `Db::query(拼接)` `Model::whereRaw(拼接)` `->where('id = '.$input)` |
| Python | `cursor.execute(sql拼接)` `connection.execute(sql)` `Django Model.objects.raw(sql)` `.extra(where=[sql])` `SQLAlchemy text(sql拼接)` |
| JS/TS | `sequelize.query(sql)` `knex.raw(sql拼接)` `mongoose.where(拼接)` `TypeORM createQueryBuilder(拼接)` `mysql.query(sql)` |
| Go | `db.Query(sql拼接)` `db.QueryRow(sql拼接)` `db.Exec(sql拼接)` `db.Raw(sql)` `db.Where(拼接)` |
| C# | `SqlCommand(sql拼接)` `context.Database.SqlQuery(sql)` `Dapper.Query(sql拼接)` `EF.Functions.Like` |
| Ruby | `ActiveRecord.where(sql拼接)` `connection.execute(sql)` `Model.find_by_sql(sql)` |
| Rust | `sqlx::query(sql拼接)` `diesel::sql_query(sql)` `diesel query.filter(拼接)` |
| C/C++ | `mysql_query(conn, sql)` `SQLExecDirect(stmt, sql)` `sprintf(sql, "SELECT...%s", input)` |

## 命令注入

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `Runtime.exec(cmd)` `ProcessBuilder(cmd)` `ProcessBuilder.command()` |
| PHP | `system(cmd)` `exec(cmd)` `shell_exec(cmd)` `passthru(cmd)` `proc_open(cmd)` `popen(cmd)` `` `cmd` `` |
| Python | `os.system(cmd)` `os.popen(cmd)` `subprocess.call(cmd, shell=True)` `subprocess.Popen(cmd, shell=True)` `eval(input)` `exec(input)` |
| JS/TS | `child_process.exec(cmd)` `child_process.execSync(cmd)` `child_process.spawn(cmd, {shell:true})` `eval(input)` `Function(input)` |
| Go | `exec.Command("sh", "-c", cmd)` `exec.Command(name, args...)` (参数数组化不完整) |
| C# | `Process.Start(cmd)` `ProcessStartInfo(cmd)` `StartInfo.UseShellExecute=true` |
| Ruby | `system(cmd)` `exec(cmd)` `` `cmd` `` `%x(cmd)` `IO.popen(cmd)` `Open3.cmd` |
| Rust | `std::process::Command::new("sh").arg("-c").arg(cmd)` `Command::new(name).args(args)` |
| C/C++ | `system(cmd)` `popen(cmd, "r")` `exec(cmd)` `execl/execlp/execle/execv` |

## 文件包含/读取 (LFI / Path Traversal)

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `new File(path)` `FileInputStream(path)` `Files.readString(path)` `Files.newInputStream(path)` `Paths.get(base, input)` |
| PHP | `include(input)` `require(input)` `include_once(input)` `require_once(input)` `file_get_contents(path)` `fopen(path)` `readfile(path)` `file(path)` |
| Python | `open(path)` `Path(path).read_text()` `send_file(path)` `os.path.join(base, input)` `flask.send_from_directory` |
| JS/TS | `fs.readFileSync(path)` `fs.createReadStream(path)` `require(path)` `path.join(base, input)` `res.sendFile(path)` |
| Go | `os.Open(path)` `ioutil.ReadFile(path)` `http.FileServer(http.Dir(base+input))` `os.ReadFile(path)` |
| C# | `File.ReadAllText(path)` `File.OpenRead(path)` `Path.Combine(base, input)` `PhysicalFileProvider` |
| Ruby | `File.read(path)` `File.open(path)` `IO.read(path)` `send_file(path)` `Rails.root.join(input)` |
| Rust | `std::fs::read_to_string(path)` `std::fs::File::open(path)` `Path::new(base).join(input)` |
| C/C++ | `fopen(path)` `open(path)` `ifstream(path)` `read(path)` |

## SSRF

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `URL(url).openConnection()` `HttpClient.send(req)` `RestTemplate.getForEntity(url)` `OkHttpClient.newCall(req)` |
| PHP | `curl_exec(ch)` `curl_setopt($ch, CURLOPT_URL, $url)` `file_get_contents($url)` `readfile($url)` |
| Python | `requests.get(url)` `urllib.request.urlopen(url)` `httpx.get(url)` `aiohttp.request(url)` `urlopen(url)` |
| JS/TS | `axios.get(url)` `fetch(url)` `request(url)` `got(url)` `http.get(url)` |
| Go | `http.Get(url)` `http.Post(url)` `http.Client.Do(req)` `net/http.Get(url)` |
| C# | `HttpClient.GetAsync(url)` `WebClient.DownloadString(url)` `HttpWebRequest.Create(url)` |
| Ruby | `Net::HTTP.get(uri)` `open(url)` `HTTParty.get(url)` `RestClient.get(url)` |
| Rust | `reqwest::get(url)` `reqwest::Client::get(url)` `ureq::get(url)` |
| C/C++ | `curl_easy_setopt(curl, CURLOPT_URL, url)` `socket + connect` |

## XSS

| 语言 | Sink 场景 |
|------|-----------|
| Java | `response.getWriter().write(input)` `Model.addAttribute(key, input)` 模板引擎未转义输出 `${input}` |
| PHP | `echo input` `print input` `<?= input ?>` 模板中 `{{ input\|raw }}` `{!! input !!}` |
| Python | `return render_template_string(input)` `response.write(input)` `Markup(input)` |
| JS/TS | `res.send(input)` `innerHTML=input` `document.write(input)` `ejs <%= input %>` (未转义用 `%-`) |
| Go | `w.Write([]byte(input))` `template.HTMLEscapeString` 未使用 `text/template` |
| C# | `Response.Write(input)` `Html.Raw(input)` `MvcHtmlString.Create(input)` 未用 `@:` 自动编码 |
| Ruby | `<%= raw input %>` `html_safe` `concat(input)` `render inline: input` |
| Rust | `write!(res, "{}", input)` `handlebars` 模板 `{{{input}}}` |

## 反序列化

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `ObjectInputStream.readObject()` `ObjectInputStream.readUnshared()` `XMLDecoder.readObject()` `Fastjson JSON.parse(input)` `Jackson.enableDefaultTyping` `XStream.fromXML(input)` `SnakeYAML yaml.load(input)` `JNDI lookup(input)` `Shiro 密钥爆破` |
| PHP | `unserialize(input)` `__wakeup()` `__destruct()` `__toString()` `__call()` `__get()` |
| Python | `pickle.loads(input)` `yaml.load(input)` `jsonpickle.decode(input)` `cPickle.loads(input)` `dill.loads(input)` |
| JS/TS | `JSON.parse(input)` (通常安全) — `eval(input)` `new Function(input)` |
| Go | `encoding/gob.NewDecoder().Decode()` `encoding/json.Unmarshal` (通常安全) |
| C# | `BinaryFormatter.Deserialize()` `LosFormatter.Deserialize()` `ObjectStateFormatter.Deserialize()` `JsonNet TypeNameHandling=Auto` `XmlSerializer.Deserialize()` `DataContractSerializer` |
| Ruby | `YAML.load(input)` `Marshal.load(input)` `Oj.load(input, mode::object)` `Psych.load(input)` |
| Rust | `serde_json::from_str` (通常安全) `bincode::deserialize` (通常安全) |
| C/C++ | 手动解析器中的内存损坏 |

## XXE

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `DocumentBuilder.parse(input)` `SAXParser.parse(input)` `SAXReader.read(input)` `XMLReader.parse(input)` `DocumentBuilderFactory DTD未禁用` |
| PHP | `simplexml_load_file(input)` `DOMDocument.load(input)` `SimpleXMLElement(input)` `XMLReader.read(input)` |
| Python | `xml.etree.ElementTree.parse(input)` `lxml.etree.parse(input)` `xml.dom.minidom.parse(input)` `SAXParser.parse(input)` |
| JS/TS | `libxmljs.parseXml(input)` `xmldom DOMParser().parseFromString(input)` `sax parser` |
| Go | `xml.Decoder.Token()` `xml.Unmarshal(input)` (默认安全) |
| C# | `XmlDocument.Load(input)` `XDocument.Load(input)` `XmlReader.Create(input)` (需设置 DtdProcessing) `DataSet.ReadXml(input)` |
| Ruby | `REXML::Document.new(input)` `Nokogiri::XML(input)` `LibXML::XML::Parser.file(input)` |
| Rust | `quick_xml::Reader::from_reader(input)` (通常安全) `serde_xml_rs::from_str(input)` |
| C/C++ | `libxml2 xmlParseFile(input)` `expat XML_Parse(input)` `xerces-c SAXParser` |

## SSTI (模板注入)

| 语言 | Sink 引擎/函数 |
|------|----------------|
| Java | `Freemarker Template.process()` `Velocity evaluate()` `Thymeleaf templateResolver` `JSP EL` |
| PHP | `Smarty fetch()` `Twig createTemplate(input)` `Blade` |
| Python | `Jinja2 from_string(input).render()` `render_template_string(input)` `Mako Template(input).render()` `Tornado render_string(input)` |
| JS/TS | `ejs.render(input)` `pug.render(input)` `nunjucks.renderString(input)` `handlebars.compile(input)` |
| Go | `text/template` / `html/template` (参数注入) |
| C# | `RazorEngine.RunCompile(input)` `dotLiquid` `Nustache` |
| Ruby | `ERB.new(input).result` `Slim::Template.new(input)` `Haml::Engine.new(input)` `Liquid::Template.parse(input)` |
| Rust | `tera` `handlebars` `maud` (通常安全) |

## 文件上传

| 语言 | Sink 函数/模式 |
|------|----------------|
| Java | `MultipartFile.transferTo(path)` `FileOutputStream(path)` `Files.write(path, bytes)` `File(path).createNewFile()` |
| PHP | `move_uploaded_file(tmp, dest)` `copy(input, dest)` `file_put_contents(path, data)` `fwrite(f, data)` |
| Python | `uploaded_file.save(path)` `open(path, 'wb')` `shutil.copy(f, path)` `a.write(bytes)` |
| JS/TS | `fs.writeFileSync(path, data)` `fs.createWriteStream(path)` `multer.diskStorage.destination` |
| Go | `os.Create(path)` `ioutil.WriteFile(path, data)` `f.Write(data)` |
| C# | `File.WriteAllBytes(path, bytes)` `file.CopyTo(stream)` `HttpPostedFile.SaveAs(path)` |
| Ruby | `File.open(path, 'wb')` `IO.binwrite(path, data)` `uploaded_file.original_filename` |
| Rust | `std::fs::write(path, data)` `File::create(path)` `tokio::fs::write(path, data)` |
| C/C++ | `fwrite(data, 1, len, f)` `write(fd, data, len)` `ofstream(path)` |
