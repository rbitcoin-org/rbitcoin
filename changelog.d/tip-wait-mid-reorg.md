Fixed

- **`waitfornewblock`, `waitforblock`, and `waitforblockheight` no longer
  return the fork point of a reorg in progress.** `invalidateblock` and a
  heavier-branch switch disconnect to the fork point before they connect the
  new branch. A wait that polled in that gap returned the fork point instead
  of the new tip. The waits now read the tip only while no tip-accept job
  runs. At the timeout or on `stop` they still answer on time, with the last
  tip they read between jobs.
