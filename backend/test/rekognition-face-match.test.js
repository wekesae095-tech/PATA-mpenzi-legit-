import test from "node:test";
import assert from "node:assert/strict";
import { compareFaceWithRekognition } from "../rekognition-face-match.js";

test("Rekognition comparison approves a matching face above the threshold", async () => {
  let command;
  const client = { send: async value => { command = value; return { FaceMatches: [{ Similarity: 97.4 }], UnmatchedFaces: [] }; } };
  const result = await compareFaceWithRekognition({ client, sourceBytes: Buffer.from("selfie"), targetBytes: Buffer.from("profile") });
  assert.equal(result.passed, true);
  assert.equal(result.similarity, 97.4);
  assert.equal(result.faceDetected, true);
  assert.equal(command.input.SimilarityThreshold, 90);
});

test("Rekognition comparison rejects a face below the threshold", async () => {
  const client = { send: async () => ({ FaceMatches: [{ Similarity: 72 }], UnmatchedFaces: [] }) };
  const result = await compareFaceWithRekognition({ client, sourceBytes: Buffer.from("a"), targetBytes: Buffer.from("b") });
  assert.equal(result.passed, false);
});

test("Rekognition comparison rejects when no matching face is returned", async () => {
  const client = { send: async () => ({ FaceMatches: [], UnmatchedFaces: [{ Face: {} }] }) };
  const result = await compareFaceWithRekognition({ client, sourceBytes: Buffer.from("a"), targetBytes: Buffer.from("b") });
  assert.equal(result.passed, false);
  assert.equal(result.faceDetected, false);
});

test("Rekognition comparison requires image buffers and a client", async () => {
  await assert.rejects(() => compareFaceWithRekognition({ client: null, sourceBytes: Buffer.from("a"), targetBytes: Buffer.from("b") }));
  await assert.rejects(() => compareFaceWithRekognition({ client: {}, sourceBytes: "a", targetBytes: Buffer.from("b") }), TypeError);
});
