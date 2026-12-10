export const STRINGS = {
  title: 'Check a KinNest record',
  intro:
    'Upload the original PDF you received to check whether it is the same file KinNest issued. Your file is not uploaded. Your browser calculates a short fingerprint of the file, and only that fingerprint is sent to KinNest.',
  codePrompt: 'Or enter the authentication code printed on the page.',
  fileMatch:
    'This file matches a record issued by KinNest. Issued: {issuedAt}. Authentication code: {code}. Pages: {pages}. This means the file is unchanged since KinNest issued it. It does not show that the entries are accurate, and it is not a legal digital signature.',
  fileMatchNoPages:
    'This file matches a record issued by KinNest. Issued: {issuedAt}. Authentication code: {code}. This means the file is unchanged since KinNest issued it. It does not show that the entries are accurate, and it is not a legal digital signature.',
  fileNoMatch:
    'No KinNest record matches this file. This can happen if the file was edited, saved again, printed to a new PDF, converted to another format, or was not made by KinNest. Try the original file as KinNest produced it.',
  codeMatch:
    'This code was issued by KinNest on {issuedAt}. A code alone does not show that a document is unchanged. To check a copy, upload the PDF below.',
  codeNoMatch: 'We could not find that code. Check the characters and try again.',
  rateLimited: 'Too many checks from your network. Please try again later.',
  error: "We couldn't complete the check. Check your connection and try again.",
  tooLarge: 'This file is too large to check here (limit 100 MB).',
  unreadable: "We couldn't read this file. Try choosing it again.",
  footerNote:
    'The check shows whether a file matches one KinNest issued. It does not show who sent it to you, or that its contents are accurate.',
  dropzoneLabel: 'Choose a PDF file or drag and drop it here',
  chooseFileButton: 'Choose PDF file',
  codeInputLabel: 'Authentication code',
  codeInputPlaceholder: 'PKB4-JXFF-PNHP-5SPY',
  checkCodeButton: 'Check',
  checkingFile: 'Checking file...',
  checkingCode: 'Checking code...',
  matchBadge: 'Match',
  noMatchBadge: 'No match',
  errorBadge: 'Check unavailable',
};
