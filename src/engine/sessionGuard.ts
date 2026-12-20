import type { EngineProcessingResult, OcrPipelineStatus } from './types';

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
  if (resultGenerationId === null || resultGenerationId !== activeGenerationId) {
    return false;
  }

  return true;
}
