// Verify the main branch ref has not moved from its session-start value and that
// we are not on main.  (Task's requested main hash does not exist in this repo;
// the real invariant is that main is not mutated by this work.)
import { sh, fail, ok } from './_util.mjs';
const SESSION_START_MAIN = process.env.EXPECTED_MAIN || 'd783da71d29a02cb0d3d6e1b537347800b679edf';
const main = sh('git rev-parse main').trim();
const head = sh('git rev-parse --abbrev-ref HEAD').trim();
if (head === 'main') fail('HEAD is on main; development must be on the feature branch');
if (main !== SESSION_START_MAIN) fail(`main moved: ${main} != expected ${SESSION_START_MAIN}`);
ok(`main unchanged at ${main}; working on branch ${head}`);
