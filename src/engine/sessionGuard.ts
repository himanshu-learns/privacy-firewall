import type { EngineProcessingResult, OcrPipelineStatus } from './types';
import {
  byteArraysEqual,
  isSafePngDataUriFormat,
  isValidImageDimension,
  MAX_SANITIZED_PNG_BYTES,
  validateSanitizedPngDataUrl,
  validateSanitizedPngDataUrlAsync,
} from './gateway/imageValidator';

export interface ProcessingGenerationSnapshot {
  activeGenerationId: number;
  resultGenerationId: number | null;
}

/**
 * Tracks monotonic processing generation IDs so superseded async OCR or
 * redaction jobs can never overwrite newer results or unlock stale exports.
 */
export class ProcessingGenerationTracker {
  private activeId = 0;
  private committedResultId: number | null = null;

  startGeneration(): number {
    this.activeId += 1;
    this.committedResultId = null;
    return this.activeId;
  }

  invalidate(): number {
    this.activeId += 1;
    this.committedResultId = null;
    return this.activeId;
  }

  isCurrent(generationId: number): boolean {
    return generationId === this.activeId;
  }

  commitResult(generationId: number): boolean {
    if (!this.isCurrent(generationId)) {
      return false;
    }
    this.committedResultId = generationId;
    return true;
  }

  getSnapshot(): ProcessingGenerationSnapshot {
    return {
      activeGenerationId: this.activeId,
      resultGenerationId: this.committedResultId,
    };
  }
}

export interface ExportEligibilityInput {
  isProcessing: boolean;
  pipelineStatus: OcrPipelineStatus;
  result: EngineProcessingResult | null;
  activeGenerationId: number;
  resultGenerationId: number | null;
}

export function canExportSanitizedResult(input: ExportEligibilityInput): boolean {
  const {
    isProcessing,
    pipelineStatus,
    result,
    activeGenerationId,
    resultGenerationId,
  } = input;

  if (isProcessing) return false;
  if (pipelineStatus !== 'completed') return false;
  if (!result) return false;
  if (result.status !== 'completed') return false;
  if (result.verificationStatus !== 'VERIFIED') return false;
  if (!result.verified) return false;
  if (!result.sanitizedBlob || !result.sanitizedDataUrl) return false;
  if (result.sanitizedBlob.type !== 'image/png') return false;
  if (result.sanitizedBlob.size <= 0 || result.sanitizedBlob.size > MAX_SANITIZED_PNG_BYTES) {
    return false;
  }
  if (
    !isValidImageDimension(result.imageWidth) ||
    !isValidImageDimension(result.imageHeight) ||
    !isSafePngDataUriFormat(result.sanitizedDataUrl)
  ) {
    return false;
  }
  if (resultGenerationId === null || resultGenerationId !== activeGenerationId) {
    return false;
  }
  if (
    !validateSanitizedPngDataUrl(
      result.sanitizedDataUrl,
      result.imageWidth,
      result.imageHeight
    ).ok
  ) {
    return false;
  }

  return true;
}

/**
 * Authoritative asynchronous export check for standalone v0.1 visual results (R4.2-AUD-01).
 * Runs full bounded zlib decompression, scanline filter verification, and strict
 * byte-for-byte equality between `sanitizedDataUrl` and `sanitizedBlob`.
 */
export async function canExportSanitizedResultAsync(
  input: ExportEligibilityInput
): Promise<boolean> {
  if (!canExportSanitizedResult(input)) return false;
  const result = input.result;
  if (!result || !result.sanitizedBlob || !result.sanitizedDataUrl) return false;

  try {
    const [pngValidation, blobBuffer] = await Promise.all([
      validateSanitizedPngDataUrlAsync(
        result.sanitizedDataUrl,
        result.imageWidth,
        result.imageHeight
      ),
      result.sanitizedBlob.arrayBuffer(),
    ]);
    if (!pngValidation.ok) return false;
    const blobBytes = new Uint8Array(blobBuffer);
    return byteArraysEqual(blobBytes, pngValidation.bytes);
  } catch {
    return false;
  }
}
