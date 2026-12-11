package mikoto.detect

import mikoto.posix.Posix
import mikoto.probe.Env

/** smaps_rollup を定期サンプリングし RssAnon の傾きを見る Detector。
  * 単発 scan では傾きは出せないので、trend サブコマンドからのみ有効。 */
object SmapsTrend extends Detector:
  def name = "smaps-trend"

  def available(env: Env) = true // /proc はいつでもある

  /** (時刻ms, RssAnonバイト) の列を受け取り、総増分/残差/churn を返す。 */
  def analyze(samples: Vector[(Long, Long)]): Option[Finding] =
    if samples.size < 2 then None
    else
      val t0 = samples.head._1
      val xs = samples.map(_._1 - t0).map(_.toDouble)
      val ys = samples.map(_._2.toDouble)
      val slope = mikoto.judge.Judge.theilSenSlope(xs, ys)
      val total = ys.last - ys.head
      val churn = (0 until ys.size - 1).map(i => math.max(0.0, ys(i + 1) - ys(i))).sum
      val residual = total - churn
      val verdict =
        if slope > 1024.0 && residual > 1024.0 * 1024.0 then Verdict.DefinitelySuspect
        else if slope > 256.0 && residual > 256.0 * 1024.0 then Verdict.IndirectlySuspect
        else if slope > 0.0 then Verdict.PossiblySuspect
        else Verdict.Clean
      Some(Finding(
        detector = name, kind = "trend",
        sizeBytes = residual.toLong,
        stack = Vector("RssAnon slope=" + slope + " B/ms"),
        verdict = verdict, confidence = math.min(1.0, slope / 4096.0),
        sampledAtEpochMs = t0
      ))

  def run(env: Env, target: Target): List[Finding] = Nil // trend コマンド側で analyze を呼ぶ

  def readRssAnon(pid: Int): Option[Long] =
    Posix.readAllLoop("/proc/" + pid + "/smaps_rollup")
      .flatMap(_.linesIterator.find(_.startsWith("RssAnon")).map(_.split("\\s+")(1).toLong))

  def readPsiMemory(): Option[String] =
    Posix.readAllLoop("/proc/pressure/memory")
