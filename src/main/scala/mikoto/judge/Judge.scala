package mikoto.judge

import mikoto.detect.Finding
import mikoto.detect.Verdict

object Judge:
  /** Theil-Sen 傾き: 全ペア傾きの中央値。O(n^2) だが n は数十程度で十分。 */
  def theilSenSlope(xs: Vector[Double], ys: Vector[Double]): Double =
    if xs.size < 2 then 0.0
    else
      val slopes = for
        i <- xs.indices
        j <- (i + 1 until xs.size)
        dx = xs(j) - xs(i)
        if dx != 0.0
      yield (ys(j) - ys(i)) / dx
      if slopes.isEmpty then 0.0
      else slopes.sorted.apply(slopes.size / 2)

  /** Finding 群を verdict の深刻度でソートして最終判定を返す。 */
  def aggregate(fs: List[Finding]): Verdict =
    if fs.isEmpty then Verdict.Clean
    else
      val order = Map(
        Verdict.Clean -> 0, Verdict.StillReachable -> 1,
        Verdict.PossiblySuspect -> 2, Verdict.IndirectlySuspect -> 3,
        Verdict.DefinitelySuspect -> 4
      )
      fs.map(_.verdict).maxBy(order)

  def exitCode(v: Verdict): Int =
    v match
      case Verdict.Clean | Verdict.StillReachable => 0
      case Verdict.PossiblySuspect | Verdict.IndirectlySuspect | Verdict.DefinitelySuspect => 1
