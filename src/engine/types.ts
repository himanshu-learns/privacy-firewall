export type SensitiveCategory =
  | 'email'
  | 'phone'
  | 'bank_account'
  | 'payment_card'
  | 'api_key'
  | 'ip_address';

export type DetectionCertainty = 'confirmed' | 'uncertain';

export interface BoundingBox {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

export interface PrivacyPolicyConfig {
  protectEmails: boolean;
  protectPhones: boolean;
  protectFinancial: boolean;
  protectApiKeys: boolean;
  protectIpAddresses: boolean;
  redactUncertain: boolean;
}

export const DEFAULT_PRIVACY_POLICY: PrivacyPolicyConfig = {
  protectEmails: true,
  protectPhones: true,
  protectFinancial: true,
  protectApiKeys: true,
  protectIpAddresses: true,
  redactUncertain: true,
};

export interface OcrSymbolBox {
  text: string;
  confidence: number;
  bbox: BoundingBox;
}

export interface OcrWordBox {
  text: string;
  confidence: number;
  bbox: BoundingBox;
  symbols: OcrSymbolBox[];
}

export interface OcrLineBox {
  text: string;
  confidence: number;
  bbox: BoundingBox;
  words: OcrWordBox[];
}

export interface OcrExtractionResult {
  lines: OcrLineBox[];
  meanConfidence: number;
  totalWords: number;
  ocrDurationMs: number;
}

export interface RawDetectionCandidate {
  id: string;
  category: SensitiveCategory;
  categoryLabel: string;
  certainty: DetectionCertainty;
  ruleName: string;
  validationNote: string;
  ocrConfidence: number;
  patternConfidence: number;
  combinedConfidence: number;
  tokenLength: number;
  bbox: BoundingBox;
  hasReliableBoundingBox: boolean;
  unreliableReason?: string;
}

export interface DetectionRecord extends RawDetectionCandidate {
  policyEnabled: boolean;
  redacted: boolean;
  redactionStatusLabel: string;
  verifiedMask: boolean;
}

export type VerificationStatus =
  | 'VERIFIED'
  | 'INSUFFICIENT_COVERAGE'
  | 'REVIEW_REQUIRED'
  | 'FAILED';

export type OcrPipelineStatus =
  | 'idle'
  | 'loading_image'
  | 'initializing_ocr'
  | 'scanning_ocr'
  | 'detecting_redacting'
  | 'completed'
  | 'insufficient_coverage'
  | 'review_required'
  | 'failed';

export interface OcrProgressUpdate {
  status: OcrPipelineStatus;
  stageLabel: string;
  progress: number;
}

export interface EngineProcessingResult {
  status: 'completed' | 'insufficient_coverage' | 'review_required' | 'failed';
  verificationStatus: VerificationStatus;
  verified: boolean;
  verificationNote: string;
  errorMessage?: string;
  imageWidth: number;
  imageHeight: number;
  durationMs: number;
  ocrDurationMs: number;
  ocrMeanConfidence: number;
  totalWordsScanned: number;
  detections: DetectionRecord[];
  confirmedDetections: DetectionRecord[];
  uncertainDetections: DetectionRecord[];
  redactedCount: number;
  categoriesDetected: SensitiveCategory[];
  sanitizedDataUrl: string | null;
  sanitizedBlob: Blob | null;
}

export interface SourceImagePayload {
  fileName: string;
  mimeType: 'image/png' | 'image/jpeg';
  fileSizeBytes: number;
  width: number;
  height: number;
  isSyntheticExample: boolean;
  sourceCanvas: HTMLCanvasElement;
  previewDataUrl: string;
}
