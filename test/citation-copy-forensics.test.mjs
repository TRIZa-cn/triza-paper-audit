import test from "node:test";
import assert from "node:assert/strict";
import {
  CITATION_COPY_SCHEMA,
  detectErrorPropagatingReferenceCopy,
  detectCitationTextCopy,
  detectReferenceBlockClone,
  detectHallucinatedReferences,
  auditCitationCopyAndBibIntegrity,
  runPaperIntegrityAudit,
  formatAuditSessionMarkdown,
} from "../bin/paper-audit.mjs";

test("v1.3.0: detects Simkin-Roychowdhury error-propagating reference copy (shared wrong pages + author typo)", () => {
  const canonicalCatalog = [
    {
      id: "OA_W2108598243",
      doi: "10.1145/3065386",
      title: "ImageNet classification with deep convolutional neural networks",
      year: 2017,
      volume: "60",
      pages: "84-90",
      firstAuthor: "Alex Krizhevsky",
    },
    {
      id: "OA_W2626778328",
      doi: "10.48550/arxiv.1706.03762",
      title: "Attention Is All You Need",
      year: 2017,
      pages: "5998-6008",
      firstAuthor: "Ashish Vaswani",
    },
  ];
  // Intermediate paper A contains BOTH a wrong page range (84-99) and misspelled surname (Krizhevski)
  const intermediatePapers = [
    {
      id: "OA_W9990001",
      title: "Survey on Deep Visual Recognition",
      references: [
        {
          refId: "R12",
          doi: "10.1145/3065386",
          title: "ImageNet classification with deep convolutional neural networks",
          year: 2017,
          volume: "60",
          pages: "84-99",
          firstAuthor: "A. Krizhevski",
        },
      ],
    },
  ];
  // Manuscript O reproduces the EXACT same errors + omits DOI on Vaswani
  const manuscriptRefs = [
    {
      refId: "[5]",
      doi: "10.1145/3065386",
      title: "ImageNet classification with deep convolutional neural networks",
      year: 2017,
      volume: "60",
      pages: "84-99",
      firstAuthor: "Alex Krizhevski",
    },
    {
      refId: "[6]",
      title: "Attention Is All You Need",
      year: 2018, // wrong year (not copied from A, still triggers BibTeX cleanup patch!)
      pages: "5998-6008",
      firstAuthor: "Ashish Vaswani",
    },
  ];

  const { errorPropagatingCopies, bibCleanupPatches } = detectErrorPropagatingReferenceCopy(
    manuscriptRefs,
    intermediatePapers,
    canonicalCatalog
  );
  assert.equal(errorPropagatingCopies.length, 1);
  assert.equal(errorPropagatingCopies[0].code, "ERROR_PROPAGATING_REFERENCE_COPY");
  assert.equal(errorPropagatingCopies[0].confidence, "HIGH");
  assert.equal(errorPropagatingCopies[0].sharedErrors.length, 2);
  // Both refs get clean bibliography fix patches
  assert.equal(bibCleanupPatches.length, 2);
  const vaswaniPatch = bibCleanupPatches.find((p) => p.refId === "[6]");
  assert.ok(vaswaniPatch.corrections.some((c) => c.field === "year" && c.suggested === "2017"));
  assert.ok(vaswaniPatch.corrections.some((c) => c.field === "doi" && c.suggested === "10.48550/arxiv.1706.03762"));
});

test("v1.3.0: detects verbatim citing-text copy while ignoring short boilerplate phrases", () => {
  const intermediatePapers = [
    {
      id: "OA_W8881",
      title: "Intermediate Survey A",
      citingContexts: [
        {
          targetId: "OA_W_B1",
          text: "Krizhevsky et al. introduced rectified linear units and overlapping max pooling to accelerate stochastic gradient convergence across two parallel GPUs.",
        },
        {
          targetId: "OA_W_B2",
          text: "In this paper we propose a novel method for image classification.",
        },
      ],
    },
  ];
  const manuscriptContexts = [
    {
      section: "Related Work",
      targetId: "OA_W_B1",
      text: "Early work introduced rectified linear units and overlapping max pooling to accelerate stochastic gradient convergence across two parallel GPUs in large datasets.",
    },
    {
      section: "Introduction",
      targetId: "OA_W_B2",
      text: "In this paper we propose a novel method for robust auditing.",
    },
  ];
  const suspects = detectCitationTextCopy(manuscriptContexts, intermediatePapers);
  assert.equal(suspects.length, 1);
  assert.equal(suspects[0].code, "CITATION_TEXT_COPY_SUSPECT");
  assert.ok(suspects[0].longestCommonWords >= 12);
  assert.equal(suspects[0].severity, "HIGH");
});

test("v1.3.0: detects Related-Work reference-block co-ordering clone and ignores method-used references", () => {
  const intermediatePapers = [
    {
      id: "OA_W_SURV",
      title: "Prior Survey X",
      references: [
        { doi: "10.1000/b1", title: "Ref B1" },
        { doi: "10.1000/b2", title: "Ref B2" },
        { doi: "10.1000/b3", title: "Ref B3" },
        { doi: "10.1000/b4", title: "Ref B4" },
        { doi: "10.1000/b5", title: "Ref B5" },
      ],
    },
  ];
  // Cloned block: 5 identical refs in same order, 0 used in Methods
  const clonedRefs = [
    { doi: "10.1000/b1", title: "Ref B1", usedInMethods: false },
    { doi: "10.1000/b2", title: "Ref B2", usedInMethods: false },
    { doi: "10.1000/b3", title: "Ref B3", usedInMethods: false },
    { doi: "10.1000/b4", title: "Ref B4", usedInMethods: false },
    { doi: "10.1000/b5", title: "Ref B5", usedInMethods: false },
  ];
  const clones = detectReferenceBlockClone(clonedRefs, intermediatePapers);
  assert.equal(clones.length, 1);
  assert.equal(clones[0].code, "REFERENCE_BLOCK_CLONE_SUSPECT");
  assert.equal(clones[0].orderPreservationRatio, 1);

  // Legitimate paper that actually uses 3/5 of those refs inside Methods -> NOT flagged as shallow block clone
  const legitRefs = clonedRefs.map((r, i) => ({ ...r, usedInMethods: i < 3 }));
  assert.equal(detectReferenceBlockClone(legitRefs, intermediatePapers).length, 0);
});

test("v1.3.0: detects AI hallucinated / ghost / Frankenstein DOI & author-year references", () => {
  const canonicalCatalog = [
    {
      id: "OA_W_REAL",
      doi: "10.1038/nature14539",
      title: "Deep learning",
      year: 2015,
      firstAuthor: "Yann LeCun",
      status: "verified",
    },
    {
      id: "OA_W_DEAD",
      doi: "10.9999/fake.2025.0001",
      title: "",
      status: "not_found",
    },
  ];
  const refs = [
    // 1. Frankenstein DOI: real LeCun Nature DOI glued to invented title
    {
      refId: "[1]",
      doi: "10.1038/nature14539",
      title: "Quantum Adversarial Diffusion Agents for Autonomous Surgery",
      year: 2024,
      firstAuthor: "J. Smith",
    },
    // 2. Non-existent DOI
    {
      refId: "[2]",
      doi: "10.9999/fake.2025.0001",
      title: "Zero-Hallucination World Models",
      year: 2025,
      venue: "Nature",
    },
    // 3. Frankenstein author + year on real title
    {
      refId: "[3]",
      title: "Deep learning",
      year: 2021,
      firstAuthor: "Robert Chen",
    },
    // 4. Unresolved ghost mainstream paper
    {
      refId: "[4]",
      title: "Neural Hyperbolic Consciousness Transformers",
      year: 2024,
      venue: "NeurIPS",
      firstAuthor: "A. Ghost",
      verificationStatus: "not_found",
    },
    // 5. Completely clean canonical paper -> 0 alerts
    {
      refId: "[5]",
      doi: "10.1038/nature14539",
      title: "Deep learning",
      year: 2015,
      firstAuthor: "Yann LeCun",
    },
  ];

  const alerts = detectHallucinatedReferences(refs, canonicalCatalog, { strictCatalogComplete: true });
  const codes = alerts.map((a) => a.code);
  assert.ok(codes.includes("DOI_TITLE_MISMATCH_FRANKENSTEIN"));
  assert.ok(codes.includes("DOI_RESOLVE_NOT_FOUND"));
  assert.ok(codes.includes("FRANKENSTEIN_AUTHOR_YEAR_MISMATCH"));
  assert.ok(codes.includes("GHOST_REFERENCE_UNRESOLVED"));
  assert.equal(alerts.filter((a) => a.refId === "[5]").length, 0);
});

test("v1.3.0: integrates end-to-end into runPaperIntegrityAudit and formatAuditSessionMarkdown offline", () => {
  const spec = {
    text: "Unpublished manuscript draft O. Never leaves local machine.",
    references: [
      {
        refId: "[1]",
        doi: "10.1038/nature14539",
        title: "Completely Invented Quantum Paper",
        year: 2025,
        firstAuthor: "A. Nobody",
      },
      {
        refId: "[2]",
        doi: "10.1145/3065386",
        title: "ImageNet classification with deep convolutional neural networks",
        year: 2017,
        pages: "84-99",
        firstAuthor: "Alex Krizhevski",
      },
    ],
    intermediatePapers: [
      {
        id: "OA_W_INTER",
        title: "Survey A",
        references: [
          {
            doi: "10.1145/3065386",
            title: "ImageNet classification with deep convolutional neural networks",
            year: 2017,
            pages: "84-99",
            firstAuthor: "A. Krizhevski",
          },
        ],
      },
    ],
    canonicalCatalog: [
      {
        id: "OA_W_LECUN",
        doi: "10.1038/nature14539",
        title: "Deep learning",
        year: 2015,
        firstAuthor: "Yann LeCun",
      },
      {
        id: "OA_W_ALEX",
        doi: "10.1145/3065386",
        title: "ImageNet classification with deep convolutional neural networks",
        year: 2017,
        pages: "84-90",
        firstAuthor: "Alex Krizhevsky",
      },
    ],
  };

  const report = runPaperIntegrityAudit(spec);
  assert.equal(report.version, "1.3.1");
  assert.equal(report.status, "BLOCK_HARD_CONTRADICTION");
  assert.equal(report.citationCopyForensics.schema, CITATION_COPY_SCHEMA);
  assert.equal(report.citationCopyForensics.counts.errorPropagatingCopies, 1);
  assert.equal(report.citationCopyForensics.counts.hallucinatedReferences, 1);
  assert.equal(report.citationCopyForensics.counts.bibCleanupPatches, 1);

  const md = formatAuditSessionMarkdown(report);
  assert.ok(md.includes("参考文献传抄、幻觉筛查与书目纠偏"));
  assert.ok(md.includes("Simkin–Roychowdhury"));
  assert.ok(md.includes("参考文献书目纠偏清单"));
});

test("v1.3.0 dogfood regression: handles Unicode diacritics, hyphenated surnames, Elsevier DOI parens, and null year", () => {
  const canonicalCatalog = [
    {
      id: "OA_W_BAIN",
      doi: "10.1016/0005-1098(83)90046-8",
      title: "Ironies of automation",
      year: 1983,
      firstAuthor: "Lisanne Bainbridge",
    },
    {
      id: "OA_W_MC38",
      doi: "10.3389/fimmu.2023.1102282",
      title: "MC38 colorectal tumor cell lines from two different sources display substantial differences",
      year: 2023,
      firstAuthor: "Barbara Schrörs",
    },
    {
      id: "OA_W_SOHL",
      doi: "10.48550/arxiv.1503.03585",
      title: "Deep Unsupervised Learning using Nonequilibrium Thermodynamics",
      year: 2015,
      firstAuthor: "Jascha Sohl-Dickstein",
    },
  ];
  const refs = [
    { refId: "[1]", doi: "https://doi.org/10.1016/0005-1098(83)90046-8", title: "Ironies of automation", year: 1983, firstAuthor: "Bainbridge" },
    { refId: "[2]", doi: "10.3389/fimmu.2023.1102282", title: "MC38 colorectal tumor cell lines from two different sources display substantial differences", year: 2023, firstAuthor: "Schrors" },
    { refId: "[3]", doi: "10.48550/arxiv.1503.03585", title: "Deep Unsupervised Learning using Nonequilibrium Thermodynamics", year: null, firstAuthor: "Sohl-Dickstein" },
  ];
  const res = auditCitationCopyAndBibIntegrity({ references: refs, canonicalCatalog });
  assert.equal(res.hallucinatedReferences.length, 0);
  assert.equal(res.bibCleanupPatches.length, 0);
});
