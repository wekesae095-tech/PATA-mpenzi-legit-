import { CompareFacesCommand } from "@aws-sdk/client-rekognition";

/**
 * Compare a live selfie against one stored profile image.
 * Credentials are supplied by the AWS SDK default provider chain (prefer
 * an attached Render IAM role; never place access keys in source control).
 */
export async function compareFaceWithRekognition({ client, sourceBytes, targetBytes, threshold = 90 }) {
  if (!client) throw new Error("Amazon Rekognition client is not configured");
  if (!Buffer.isBuffer(sourceBytes) || !Buffer.isBuffer(targetBytes)) {
    throw new TypeError("Face comparison images must be Buffers");
  }
  if (!sourceBytes.length || !targetBytes.length) throw new TypeError("Face comparison images cannot be empty");
  const response = await client.send(new CompareFacesCommand({
    SourceImage: { Bytes: sourceBytes },
    TargetImage: { Bytes: targetBytes },
    SimilarityThreshold: threshold
  }));
  const matches = Array.isArray(response.FaceMatches) ? response.FaceMatches : [];
  const best = matches.reduce((current, item) =>
    Number(item?.Similarity || 0) > Number(current?.Similarity || 0) ? item : current, null);
  const similarity = best ? Number(best.Similarity || 0) : 0;
  return {
    passed: Boolean(best && similarity >= threshold),
    similarity,
    faceDetected: Boolean(best),
    unmatchedFaceCount: Array.isArray(response.UnmatchedFaces) ? response.UnmatchedFaces.length : 0
  };
}
