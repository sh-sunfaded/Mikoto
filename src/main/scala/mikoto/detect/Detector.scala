package mikoto.detect

import mikoto.probe.Env

enum Verdict:
  case DefinitelySuspect, IndirectlySuspect, PossiblySuspect, StillReachable, Clean

final case class Finding(
    detector: String,
    kind: String,
    sizeBytes: Long,
    stack: Vector[String],
    verdict: Verdict,
    confidence: Double,
    sampledAtEpochMs: Long
)

enum Target:
  case Pid(n: Int)
  case AllProcesses

trait Detector:
  def name: String
  def available(env: Env): Boolean
  def run(env: Env, target: Target): List[Finding]

/** フォールバックチェーン。優先度順に並べ、available なものを全部走らせる。 */
object Chain:
  def run(env: Env, t: Target, ds: List[Detector]): List[Finding] =
    ds.filter(_.available(env)).flatMap(_.run(env, t))
