import React, { useRef, useState } from 'react';
import { FileImage, FlaskConical, Trash2, Upload } from 'lucide-react';
import { SYNTHETIC_SAMPLES, type SyntheticSampleMeta } from '../engine/syntheticSamples';
import type { SourceImagePayload } from '../engine';

interface ScreenshotInputZoneProps {
  sourceImage: SourceImagePayload | null;
  isProcessing: boolean;
  inputError: string | null;
  onFileSelected: (file: File) => void;
  onLoadSynthetic: (sampleId: SyntheticSampleMeta['id']) => void;
  onClearImage: () => void;
}

export const ScreenshotInputZone: React.FC<ScreenshotInputZoneProps> = ({
  sourceImage,
  isProcessing,
  inputError,
  onFileSelected,
  onLoadSynthetic,
  onClearImage,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isProcessing) setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (isProcessing) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      onFileSelected(file);
    }
  };

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onFileSelected(file);
    }
    e.target.value = '';
  };

  return (
    <section
      aria-labelledby="screenshot-input-heading"
      className="bg-[#10161E] border border-[#1E2936] rounded-lg"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#1E2936]">
        <div>
          <h2
            id="screenshot-input-heading"
            className="text-sm font-semibold text-[#E6EDF3]"
          >
            Screenshot Input
          </h2>
          <p className="text-xs text-[#8B98A9] mt-0.5">
            PNG or JPEG processed strictly inside browser memory.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isProcessing}
            onClick={() => onLoadSynthetic('billing_console')}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
          >
            <FlaskConical className="w-3.5 h-3.5" />
            <span>Load Synthetic Example</span>
          </button>

          <button
            type="button"
            disabled={isProcessing}
            onClick={() => onLoadSynthetic('devops_incident')}
            title={SYNTHETIC_SAMPLES[1].description}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-50 disabled:cursor-not-allowed text-[#CBD5E1] text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
          >
            <span>Incident Sample</span>
          </button>
        </div>
      </div>

      <div className="p-5 space-y-4">
        <input
          ref={fileInputRef}
          type="file"
          accept="image/png,image/jpeg"
          onChange={handleInputChange}
          className="sr-only"
          aria-label="Upload PNG or JPEG screenshot"
        />

        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`rounded-md border border-dashed transition-colors duration-150 p-6 text-center ${
            isDragging
              ? 'border-[#22C55E] bg-[#16A34A]/10'
              : 'border-[#283546] bg-[#0B1016] hover:border-[#3A4C63]'
          }`}
        >
          <div className="flex flex-col items-center justify-center gap-3">
            <div className="p-2.5 rounded-md bg-[#141C26] border border-[#1E2936]">
              <Upload className="w-5 h-5 text-[#8B98A9]" />
            </div>
            <div className="space-y-1">
              <p className="text-sm font-medium text-[#E6EDF3]">
                Drop a synthetic PNG or JPEG screenshot here
              </p>
              <p className="text-xs text-[#8B98A9]">
                No files are uploaded to any server or external AI service.
              </p>
            </div>
            <button
              type="button"
              disabled={isProcessing}
              onClick={() => fileInputRef.current?.click()}
              className="px-4 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-50 text-xs font-medium text-[#E6EDF3] transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
            >
              Browse Files
            </button>
          </div>
        </div>

        {inputError && (
          <div
            role="alert"
            className="px-4 py-3 rounded-md bg-[#DC2626]/10 border border-[#DC2626]/40 text-xs text-[#FCA5A5]"
          >
            {inputError}
          </div>
        )}

        {sourceImage && (
          <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 rounded-md bg-[#0B1016] border border-[#1E2936]">
            <div className="flex items-center gap-3 min-w-0">
              <img
                src={sourceImage.previewDataUrl}
                alt="Loaded screenshot thumbnail"
                className="w-14 h-10 object-cover rounded border border-[#1E2936] bg-black shrink-0"
              />
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-xs font-medium text-[#E6EDF3]">
                  <FileImage className="w-3.5 h-3.5 text-[#22C55E] shrink-0" />
                  <span className="truncate">{sourceImage.fileName}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs text-[#8B98A9] font-mono tabular-nums mt-0.5">
                  <span>
                    {sourceImage.width} × {sourceImage.height} px
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{sourceImage.mimeType === 'image/jpeg' ? 'JPEG' : 'PNG'}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {sourceImage.isSyntheticExample
                      ? 'Synthetic Sample'
                      : `${Math.max(1, Math.round(sourceImage.fileSizeBytes / 1024))} KB`}
                  </span>
                </div>
              </div>
            </div>

            <button
              type="button"
              disabled={isProcessing}
              onClick={onClearImage}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium text-[#8B98A9] hover:text-[#E6EDF3] hover:bg-[#161E29] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
          </div>
        )}
      </div>
    </section>
  );
};
