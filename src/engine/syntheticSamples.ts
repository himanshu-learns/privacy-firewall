export interface SyntheticSampleMeta {
  id: 'billing_console' | 'devops_incident';
  label: string;
  fileName: string;
  description: string;
}

export const SYNTHETIC_SAMPLES: SyntheticSampleMeta[] = [
  {
    id: 'billing_console',
    label: 'Account & API Console (Synthetic)',
    fileName: 'synthetic-account-console.png',
    description:
      'Simulated customer workspace with synthetic email, phone, test card, IBAN, account number, API key, IPv4, and an unverified build reference number.',
  },
  {
    id: 'devops_incident',
    label: 'Cloud Incident Ticket (Synthetic)',
    fileName: 'synthetic-devops-ticket.png',
    description:
      'Simulated engineering ticket containing synthetic bearer token, server IP, contact info, and a non-sensitive trace number.',
  },
];

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

export function generateSyntheticScreenshot(
  sampleId: SyntheticSampleMeta['id'] = 'billing_console'
): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.width = 1280;
  canvas.height = 800;

  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Failed to create 2D canvas context for synthetic screenshot.');
  }

  // Clean high-contrast light desktop surface for reliable local OCR accuracy
  ctx.fillStyle = '#F1F5F9';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // Simulated browser top chrome
  ctx.fillStyle = '#0F172A';
  ctx.fillRect(0, 0, canvas.width, 64);

  ctx.fillStyle = '#E2E8F0';
  ctx.font = '600 20px "Plus Jakarta Sans", Arial, sans-serif';
  ctx.fillText('SYNTHETIC TEST PORTAL  —  NON-PRODUCTION SAMPLE SCREENSHOT', 36, 40);

  // Main window container
  drawRoundedRect(ctx, 36, 92, 1208, 672, 12);
  ctx.fillStyle = '#FFFFFF';
  ctx.fill();
  ctx.lineWidth = 2;
  ctx.strokeStyle = '#CBD5E1';
  ctx.stroke();

  if (sampleId === 'billing_console') {
    // Section header
    ctx.fillStyle = '#0F172A';
    ctx.font = '700 26px "Plus Jakarta Sans", Arial, sans-serif';
    ctx.fillText('Customer Billing & Developer Access Profile', 72, 146);

    ctx.fillStyle = '#475569';
    ctx.font = '400 18px "Public Sans", Arial, sans-serif';
    ctx.fillText(
      'Synthetic test data generated locally for visual privacy verification.',
      72,
      180
    );

    // Divider
    ctx.fillStyle = '#E2E8F0';
    ctx.fillRect(72, 204, 1136, 2);

    const rows: Array<{ label: string; value: string; note?: string }> = [
      {
        label: 'Primary Contact Email',
        value: 'alex.mercer@synthetic-example.test',
      },
      {
        label: 'Verified Phone',
        value: '+1 (415) 555-0194',
      },
      {
        label: 'Test Payment Card',
        value: '4111 1111 1111 1111',
      },
      {
        label: 'Settlement Bank Account',
        value: 'Account: 849201746352',
      },
      {
        label: 'European IBAN',
        value: 'IBAN: DE89 3704 0044 0532 0130 00',
      },
      {
        label: 'Sandbox API Secret Key',
        value: 'sk_test_51Nx9QpSyntheticKeyExample8842',
      },
      {
        label: 'Allowlisted Host IP',
        value: '192.168.14.205',
      },
      {
        label: 'Reference Sequence (Non-Bank)',
        value: '904827163549',
      },
    ];

    let y = 258;
    for (const row of rows) {
      // Subtle row band
      ctx.fillStyle = '#F8FAFC';
      ctx.fillRect(72, y - 30, 1136, 52);
      ctx.strokeStyle = '#E2E8F0';
      ctx.lineWidth = 1;
      ctx.strokeRect(72, y - 30, 1136, 52);

      // Label
      ctx.fillStyle = '#334155';
      ctx.font = '600 19px "Public Sans", Arial, sans-serif';
      ctx.fillText(row.label, 96, y + 3);

      // Value rendered crisply in monospace/sans with strong contrast for OCR
      ctx.fillStyle = '#0F172A';
      ctx.font = '500 20px "JetBrains Mono", Consolas, monospace';
      ctx.fillText(row.value, 470, y + 3);

      y += 64;
    }
  } else {
    ctx.fillStyle = '#0F172A';
    ctx.font = '700 26px "Plus Jakarta Sans", Arial, sans-serif';
    ctx.fillText('Infrastructure Incident Escalation #4092', 72, 146);

    ctx.fillStyle = '#475569';
    ctx.font = '400 18px "Public Sans", Arial, sans-serif';
    ctx.fillText(
      'Synthetic incident payload for testing credential and network address masking.',
      72,
      180
    );

    ctx.fillStyle = '#E2E8F0';
    ctx.fillRect(72, 204, 1136, 2);

    const lines = [
      'On-Call Engineer Email:  jordan.lee@synthetic-ops.test',
      'Escalation Telephone:   +1 (206) 555-0148',
      'Gateway Node Address:   10.24.118.42',
      'Auth Header Token:      ghp_SyntheticTokenExample992837465512',
      'Payout Account ID:      Acct 774109283651',
      'Telemetry Packet Seq:   883920147562',
    ];

    let y = 264;
    for (const line of lines) {
      ctx.fillStyle = '#F8FAFC';
      ctx.fillRect(72, y - 30, 1136, 56);
      ctx.strokeStyle = '#E2E8F0';
      ctx.lineWidth = 1;
      ctx.strokeRect(72, y - 30, 1136, 56);

      ctx.fillStyle = '#0F172A';
      ctx.font = '500 21px "JetBrains Mono", Consolas, monospace';
      ctx.fillText(line, 96, y + 5);
      y += 74;
    }
  }

  return canvas;
}
