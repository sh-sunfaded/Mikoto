package mikoto.report

import mikoto.detect.Finding
import mikoto.detect.Verdict
import mikoto.probe.Env

object Report:
  /** JSON レポート。ujson (upickle) で組み立て、indent=2 の pretty print で返す。
    * (2026-12-12: 自前ミニ出力から ujson へ差し替え。文字列エスケープも ujson 任せになり堅牢化。
    *  e2e は "key": value 形式 (コロン+スペース) で grep するので indent=2 は維持すること) */
  def toJson(env: Env, fs: List[Finding], verdict: Verdict): String =
    val findings = fs.map { f =>
      ujson.Obj(
        "detector" -> f.detector,
        "kind" -> f.kind,
        "sizeBytes" -> f.sizeBytes,
        "stack" -> f.stack,
        "verdict" -> f.verdict.toString,
        "confidence" -> f.confidence,
        "sampledAtEpochMs" -> f.sampledAtEpochMs
      )
    }
    val obj = ujson.Obj(
      "kernel" -> env.kernel,
      "hasBtf" -> env.hasBtf,
      "capsEff" -> env.capsEff.toVector.sorted,
      "kmemleakAvailable" -> env.kmemleakAvailable,
      "unprivilegedBpfDisabled" -> env.unprivilegedBpfDisabled,
      "externalTools" -> env.externalTools.toVector.sorted,
      "verdict" -> verdict.toString,
      "findings" -> findings
    )
    ujson.write(obj, indent = 2)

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
