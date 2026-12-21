# -*- coding: utf-8 -*-
# report_docx_gen.py：按代码审计报告模板生成 Word(.docx)。
# 用法：python report_docx_gen.py <report_data.json> <output.docx>
# report_data.json 由 vermilion 后端生成（report.ReportData 结构）。
import json
import sys

from docx import Document
from docx.shared import Pt, RGBColor
from docx.oxml.ns import qn


def set_cn_font(run, name="宋体", size=None, bold=None, color=None):
    """给 run 设置中文字体（ascii + eastAsia 都设，避免 Word 显示异常）。"""
    run.font.name = name
    r = run._element
    rPr = r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = rPr.makeelement(qn("w:rFonts"), {})
        rPr.append(rFonts)
    rFonts.set(qn("w:eastAsia"), name)
    rFonts.set(qn("w:ascii"), name)
    rFonts.set(qn("w:hAnsi"), name)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.font.bold = bold
    if color is not None:
        run.font.color.rgb = RGBColor(*color)


def heading(doc, text, level=1):
    p = doc.add_heading(level=level)
    run = p.add_run(text)
    set_cn_font(run, name="微软雅黑", bold=True)
    return p


def para(doc, text, size=10.5, bold=False):
    p = doc.add_paragraph()
    run = p.add_run(text)
    set_cn_font(run, name="宋体", size=size, bold=bold)
    return p


def add_table(doc, headers, rows):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(h)
        set_cn_font(run, name="微软雅黑", bold=True)
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(v))
            set_cn_font(run, name="宋体")
    return t


def main():
    if len(sys.argv) < 3:
        print("用法: python report_docx_gen.py <report_data.json> <output.docx>")
        sys.exit(1)
    json_path, out_path = sys.argv[1], sys.argv[2]
    with open(json_path, "r", encoding="utf-8-sig") as f:
        d = json.load(f)

    doc = Document()
    # 标题
    title = doc.add_paragraph()
    title.alignment = 1
    run = title.add_run("%s — %s" % (d.get("report_title", "代码安全审计报告"), d.get("title", "未命名项目")))
    set_cn_font(run, name="微软雅黑", size=20, bold=True)
    para(doc, "审计对象：%s" % d.get("title", "（未指定）"))
    para(doc, "审计目标：%s" % d.get("goal", "（未指定）"))
    para(doc, "生成时间：%s" % d.get("generated_at", ""))
    doc.add_paragraph()

    # 一、审计背景和目标
    heading(doc, "一、审计背景和目标", 1)
    para(doc, d.get("goal") or "对目标源码做授权代码安全审计，识别可被外部利用的代码缺陷，定位漏洞位置，并给出整改建议。")

    # 二、项目概述
    heading(doc, "二、项目概述", 1)
    heading(doc, "2.1 审计对象", 2)
    para(doc, d.get("title", "（未指定）"))
    heading(doc, "2.2 漏洞定级标准", 2)
    para(doc, "风险值 = 影响程度（R）× 0.40 + 被利用难易程度（I）× 0.35 + 可控性（C）× 0.25")

    sev_count = d.get("sev_count", {})
    sev_order = [("critical", "严重"), ("high", "高危"), ("medium", "中危"), ("low", "低危"), ("info", "信息")]
    heading(doc, "2.3 等级统计", 2)
    rows = []
    total = 0
    for key, label in sev_order:
        c = sev_count.get(key, 0)
        if c > 0:
            rows.append([label, c])
            total += c
    rows.append(["合计", total])
    add_table(doc, ["等级", "数量"], rows)
    doc.add_paragraph()

    class_count = d.get("class_count", {})
    if class_count:
        heading(doc, "2.4 分类统计", 2)
        add_table(doc, ["漏洞分类", "数量"], [[k, v] for k, v in sorted(class_count.items())])
        doc.add_paragraph()

    # 三、审计结果汇总
    heading(doc, "三、审计结果汇总", 1)
    groups = d.get("groups", [])
    if not groups:
        para(doc, "本次未确认漏洞。")
    else:
        para(doc, "共确认 %d 个漏洞，按等级分节列出；每条含 编号 / 名称 / 漏洞类别 / 漏洞描述 / 漏洞位置·问题代码·修复建议·PoC。" % len(d.get("findings", [])))
        sec = 1
        for g in groups:
            label = g.get("severity_label") or g.get("severity")
            items = g.get("items", [])
            heading(doc, "3.%d %s等级缺陷（%d 条）" % (sec, label, len(items)), 2)
            sec += 1
            for it in items:
                heading(doc, "%s: %s" % (it.get("id", ""), it.get("name", "未命名")), 3)
                para(doc, "漏洞类别：%s" % (it.get("vulnclass") or "未分类"))
                para(doc, "危险等级：%s" % (it.get("severity_label") or it.get("severity")))
                para(doc, "漏洞描述：%s" % (it.get("summary") or "（无描述）"))
                poc = it.get("poc", "")
                if poc:
                    para(doc, "漏洞位置 / 问题代码 / 修复建议 / PoC：")
                    for line in poc.split("\n"):
                        para(doc, line, size=9)
                doc.add_paragraph()

    # 四、审计结论与建议
    heading(doc, "四、审计结论与建议", 1)
    parts = []
    for key, label in sev_order:
        c = sev_count.get(key, 0)
        if c > 0:
            parts.append("%s %d" % (label, c))
    para(doc, "审计结论：本次共确认 %d 个漏洞（%s）。" % (total, "，".join(parts)))
    para(doc, "整改建议：建议优先修复严重与高危缺陷；中危及低危按业务暴露面与可被利用难易程度排期整改；同类框架级共性问题应统一修复，避免逐点打补丁。")

    doc.save(out_path)
    print("OK %s" % out_path)


if __name__ == "__main__":
    main()