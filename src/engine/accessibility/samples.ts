import type { AccessibilityTreeInput } from './types';

export interface AccessibilitySampleMeta {
  id: 'billing_form' | 'oauth_callback' | 'strict_review';
  label: string;
  description: string;
  tree: AccessibilityTreeInput;
}

export const ACCESSIBILITY_SAMPLES: AccessibilitySampleMeta[] = [
  {
    id: 'billing_form',
    label: 'Billing & Account Form',
    description:
      'Synthetic accessibility tree with labelledBy/controls banking context, Non-Bank reference, password field, email, phone, and API token.',
    tree: {
      schemaVersion: '1.0',
      sourceFormat: 'generic',
      root: {
        id: 'win_main',
        role: 'window',
        name: 'Account Settings — Synthetic Workspace',
        bounds: { x: 0, y: 0, width: 1280, height: 800 },
        children: [
          {
            id: 'form_billing',
            role: 'form',
            name: 'Billing Profile',
            bounds: { x: 40, y: 80, width: 640, height: 520 },
            children: [
              {
                id: 'lbl_acct',
                role: 'label',
                name: 'Settlement Bank Account Number',
                relationships: { controls: ['txt_acct'] },
                bounds: { x: 60, y: 120, width: 240, height: 24 },
              },
              {
                id: 'txt_acct',
                role: 'textbox',
                value: '849201746352',
                relationships: { labelledBy: ['lbl_acct'] },
                bounds: { x: 310, y: 120, width: 280, height: 32 },
              },
              {
                id: 'lbl_nonbank',
                role: 'label',
                name: 'Reference Sequence (Non-Bank)',
                relationships: { controls: ['txt_nonbank'] },
                bounds: { x: 60, y: 170, width: 240, height: 24 },
              },
              {
                id: 'txt_nonbank',
                role: 'textbox',
                value: '904827163549',
                relationships: { labelledBy: ['lbl_nonbank'] },
                bounds: { x: 310, y: 170, width: 280, height: 32 },
              },
              {
                id: 'txt_unrelated',
                role: 'textbox',
                name: 'Tracking Code',
                value: '738291046512',
                bounds: { x: 310, y: 220, width: 280, height: 32 },
              },
              {
                id: 'pwd_pin',
                role: 'password',
                name: 'Vault Passcode',
                value: 'x9!kP2',
                states: { protected: true, focused: false },
                attributes: { inputType: 'password', autocomplete: 'current-password' },
                bounds: { x: 310, y: 270, width: 280, height: 32 },
              },
              {
                id: 'txt_email',
                role: 'textbox',
                name: 'Primary Contact Email',
                value: 'alex.mercer@synthetic-example.test',
                bounds: { x: 310, y: 320, width: 280, height: 32 },
              },
              {
                id: 'txt_phone',
                role: 'textbox',
                name: 'Phone Number',
                value: '+1 (415) 555-0194',
                bounds: { x: 310, y: 370, width: 280, height: 32 },
              },
              {
                id: 'txt_key',
                role: 'textbox',
                name: 'Webhook Key',
                value: 'sk_test_SyntheticKey9876543210ABCDE',
                bounds: { x: 310, y: 420, width: 320, height: 32 },
              },
              {
                id: 'btn_save',
                role: 'button',
                name: 'Save Changes',
                states: { disabled: false },
                bounds: { x: 310, y: 480, width: 140, height: 36 },
              },
            ],
          },
        ],
      },
    },
  },
  {
    id: 'oauth_callback',
    label: 'OAuth URL & Encoded Data',
    description:
      'Synthetic tree exercising URL user-info credentials, query tokens, fragment tokens, IPv4 addresses, and percent-encoded emails.',
    tree: {
      schemaVersion: '1.0',
      sourceFormat: 'cdp-ax',
      root: {
        id: 'doc_oauth',
        role: 'document',
        name: 'Callback Inspector (Synthetic)',
        url: 'https://demo_user:Sup3rSecretPass@callback.synthetic.test/oauth?access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig_demo_12345&user_hint=alex.mercer%40synthetic-example.test#refresh_token=rft_synthetic_9988776655',
        bounds: { x: 0, y: 0, width: 1200, height: 700 },
        children: [
          {
            id: 'lnk_audit',
            role: 'link',
            name: 'Debug endpoint 192.168.10.42',
            url: 'https://192.168.10.42/v1/export?api_key=AIzaSySyntheticDemoKey1234567890ABCD',
            bounds: { x: 32, y: 60, width: 360, height: 28 },
          },
          {
            id: 'txt_note',
            role: 'text',
            name: 'Session status',
            value: 'Redirect received safely\nSupport: support@synthetic-example.test',
            bounds: { x: 32, y: 110, width: 420, height: 48 },
          },
        ],
      },
    },
  },
  {
    id: 'strict_review',
    label: 'Unclassified Fields (Fail-Closed)',
    description:
      'Synthetic tree containing non-standard unknownFields to demonstrate strict REVIEW_REQUIRED fail-closed blocking.',
    tree: {
      schemaVersion: '1.0',
      sourceFormat: 'custom-agent',
      root: {
        id: 'win_strict',
        role: 'window',
        name: 'Custom Adapter Payload',
        bounds: { x: 0, y: 0, width: 800, height: 600 },
        children: [
          {
            id: 'txt_node',
            role: 'textbox',
            name: 'Note',
            value: 'Synthetic note content',
            unknownFields: {
              rawNativeBlob: { opaque: true, pointer: '0x00ff' },
            },
          },
        ],
      },
    },
  },
];
