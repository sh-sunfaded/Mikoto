package mikoto.report

import mikoto.detect.Finding
import mikoto.detect.Verdict
import mikoto.probe.Env

object Report:
  private def q(s: String): String = "\"" + s + "\""

  def toJson(env: Env, fs: List[Finding], verdict: Verdict): String =
    val sb = new StringBuilder
    sb.append("{" + "\n")
    sb.append("  " + q("kernel") + ": " + q(env.kernel) + ",\n")
    sb.append("  " + q("hasBtf") + ": " + env.hasBtf + ",\n")
    sb.append("  " + q("capsEff") + ": [" + env.capsEff.map(q).mkString(", ") + "],\n")
    sb.append("  " + q("kmemleakAvailable") + ": " + env.kmemleakAvailable + ",\n")
    sb.append("  " + q("unprivilegedBpfDisabled") + ": " + env.unprivilegedBpfDisabled + ",\n")
    sb.append("  " + q("externalTools") + ": [" + env.externalTools.map(q).mkString(", ") + "],\n")
    sb.append("  " + q("verdict") + ": " + q(verdict.toString) + ",\n")
    sb.append("  " + q("findings") + ": [\n")
    fs.zipWithIndex.foreach { case (f, i) =>
      sb.append("    {\n")
      sb.append("      " + q("detector") + ": " + q(f.detector) + ",\n")
      sb.append("      " + q("kind") + ": " + q(f.kind) + ",\n")
      sb.append("      " + q("sizeBytes") + ": " + f.sizeBytes + ",\n")
      sb.append("      " + q("stack") + ": [" + f.stack.map(q).mkString(", ") + "],\n")
      sb.append("      " + q("verdict") + ": " + q(f.verdict.toString) + ",\n")
      sb.append("      " + q("confidence") + ": " + f.confidence + ",\n")
      sb.append("      " + q("sampledAtEpochMs") + ": " + f.sampledAtEpochMs + "\n")
      sb.append(if i == fs.size - 1 then "    }\n" else "    },\n")
    }
    sb.append("  ]\n}")
    sb.toString

  def toMarkdown(env: Env, fs: List[Finding], verdict: Verdict): String =
    val sb = new StringBuilder
    sb.append("# Mikoto 診断レポート\n\n")
    sb.append("- kernel: " + env.kernel + "\n")
    sb.append("- BTF: " + env.hasBtf + "\n")
    sb.append("- CapEff: " + env.capsEff.mkString(", ") + "\n")
    sb.append("- kmemleak: " + env.kmemleakAvailable + "\n")
    sb.append("- unprivileged_bpf_disabled: " + env.unprivilegedBpfDisabled + "\n")
    sb.append("- 総合判定: **" + verdict + "**\n\n")
    sb.append("## Findings\n\n")
    if fs.isEmpty then sb.append("(なし)\n")
    else
      fs.foreach { f =>
        sb.append("### " + f.detector + " / " + f.kind + " — " + f.verdict + " (conf=" + f.confidence + ")\n\n")
        sb.append("- sizeBytes: " + f.sizeBytes + "\n")
        sb.append("- stack:\n")
        f.stack.foreach(s => sb.append("  - " + s + "\n"))
        sb.append("\n")
      }
    sb.toString
