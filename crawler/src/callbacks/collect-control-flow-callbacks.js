
module.exports = {
  collectControlFlowPerPageCallbacks
};

const fs = require('fs').promises;
const path = require('path');

/**
 * Collect control-flow conditions and candidate
 * DOM-clobbering targets from each frame.
 *
 * @param {Visitor} visitor
 * @param {*} page
 */
async function collectControlFlowPerPageCallbacks(visitor, page) {

  let allControlFlowConditions = [];
  let allCandidateTargets = [];
  let allBranchRecords = [];

  // Collect analysis results from a frame
  const collectFromFrame = async (frame) => {
    try {
      return await frame.evaluate(() => {
        const analysis = window.J$$?.analysis;

        return {
          conditions: analysis?.controlFlowConditions || [],
          candidates: analysis?.candidateTargets || [],
          branches: analysis?.branchRecords || []
        };
      });
    } catch (error) {
      visitor.logger.warn(
        `Failed to collect analysis from frame: ${error.message}`
      );

      return {
        conditions: [],
        candidates: []
      };
    }
  };

  // Collect from the main frame
  const mainFrameResults = await collectFromFrame(page.mainFrame());

  allControlFlowConditions.push(
    ...mainFrameResults.conditions
  );

  allCandidateTargets.push(
    ...mainFrameResults.candidates
  );
  allBranchRecords.push(
    ...mainFrameResults.branches
  );

  // Collect from child frames as well
  for (const frame of page.frames()) {
    if (frame === page.mainFrame()) {
      continue;
    }

    const results = await collectFromFrame(frame);

    allControlFlowConditions.push(
      ...results.conditions
    );

    allCandidateTargets.push(
      ...results.candidates
    );
    allBranchRecords.push(
      ...results.branches
    );
  }

  // Deduplicate candidate targets by object/property
  const seenCandidates = new Set();

  allCandidateTargets = allCandidateTargets.filter(candidate => {
    const key = `${candidate.object}:${candidate.property}`;

    if (seenCandidates.has(key)) {
      return false;
    }

    seenCandidates.add(key);
    return true;
  });

  // Output paths
  const controlFlowSavePath = path.join(
    visitor.webpageCrawlerFolder,
    'conditions.json'
  );

  const candidatesSavePath = path.join(
    visitor.webpageCrawlerFolder,
    'candidates.json'
  );

  const branchesSavePath = path.join(
    visitor.webpageCrawlerFolder,
    "branches.json"
  );
  
  try {
    await fs.mkdir(visitor.webpageCrawlerFolder, {
      recursive: true
    });
    
    await fs.writeFile(
      controlFlowSavePath,
      JSON.stringify(allControlFlowConditions, null, 2)
    );
    
    // Save candidate targets
    await fs.writeFile(
      candidatesSavePath,
      JSON.stringify(allCandidateTargets, null, 2)
    );
    
    await fs.writeFile(
      branchesSavePath,
      JSON.stringify(allBranchRecords, null, 2)
    );

    visitor.logger.info(
      `[CHAIN DETECTOR] Saved ${allCandidateTargets.length} candidates`
    );

  } catch (error) {
    visitor.logger.error(
      `Failed to save chain detector results: ${error.message}`
    );
    throw error;
  }
}
