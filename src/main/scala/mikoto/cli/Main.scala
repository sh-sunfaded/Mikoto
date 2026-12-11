package mikoto.cli

import mikoto.probe.Probe
import mikoto.detect.{Chain, Detector, SmapsTrend, Kmemleak, EbpfMemleak, Target, Verdict}
import mikoto.judge.Judge
import mikoto.report.Report

object Main:
  private val detectors: List[Detector] = List(EbpfMemleak, Kmemleak, SmapsTrend)

  def main(args: Array[String]): Unit =
    val env = Probe.run()
    val code = args.toList match
      case "version" :: Nil =>
        println("mikoto 0.1.0 (Scala Native 0.5.13 / Scala 3.9 LTS)")
        0
      case "probe" :: Nil =>
        println(Report.toJson(env, Nil, Verdict.Clean))
        0
      case "scan" :: rest =>
        // --pid があればそのプロセス、無ければ全プロセス一括 (Target.AllProcesses)
        val target = parsePid(rest).map(Target.Pid(_)).getOrElse(Target.AllProcesses)
        val fs = Chain.run(env, target, detectors)
        val v = Judge.aggregate(fs)
        println(Report.toMarkdown(env, fs, v))
        println(Report.toJson(env, fs, v))
        Judge.exitCode(v)
      case "trend" :: rest =>
        (parsePid(rest), parseDuration(rest)) match
          case (Some(pid), Some(durSec)) =>
            val intervalMs = 1000L
            val n = (durSec * 1000L / intervalMs).toInt
            val samples = (0 until n).toVector.map { _ =>
              val t = System.currentTimeMillis()
              val r = SmapsTrend.readRssAnon(pid).getOrElse(0L)
              Thread.sleep(intervalMs)
              (t, r)
            }
            val fs = SmapsTrend.analyze(samples).toList
            val v = Judge.aggregate(fs)
            println(Report.toMarkdown(env, fs, v))
            println(Report.toJson(env, fs, v))
            Judge.exitCode(v)
          case _ => usage(); 2
      case "report" :: Nil =>
        println("(report は scan/trend の出力をファイルに保存してください)")
        0
      case _ => usage(); 2
    if code != 0 then sys.exit(code)

  private def parsePid(args: List[String]): Option[Int] =
    args.sliding(2).collectFirst { case "--pid" :: v :: _ => v.toInt }

  private def parseDuration(args: List[String]): Option[Long] =
    args.sliding(2).collectFirst { case "--duration" :: v :: _ => v.toLong }

  private def usage(): Unit =
    println("""usage:
  mikoto probe
  mikoto scan [--pid N]              # --pid 無しで全プロセス一括スキャン
  mikoto trend --pid N --duration SECONDS
  mikoto report
  mikoto version""")
