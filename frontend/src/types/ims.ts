export type NetworkFunction =
  | "UE"
  | "P-CSCF"
  | "I-CSCF"
  | "S-CSCF"
  | "E-CSCF"
  | "BGCF"
  | "MGCF"
  | "TAS"
  | "SBC"
  | "MRF"
  | "PCRF"
  | "PCF"
  | "HSS"
  | "UDM"
  | "UDR"
  | "SMF"
  | "AMF"
  | "IMS_AS"
  | "DNS"
  | "UNKNOWN";

export type CallState =
  | "SUCCESS"
  | "FAILED"
  | "INCOMPLETE"
  | "CANCELLED"
  | "BUSY"
  | "USER_NOT_FOUND"
  | "TIMEOUT"
  | "DECLINED";

export type CaptureStatus =
  | "UPLOADING"
  | "QUEUED"
  | "PARSING"
  | "CORRELATING"
  | "ANALYZING"
  | "COMPLETED"
  | "FAILED";

export interface CaptureSummary {
  id: string;
  filename: string;
  file_format: string;
  file_size_bytes: number;
  status: CaptureStatus;
  progress_pct: number;
  total_packets: number;
  total_sip_calls: number;
  total_diameter_sessions: number;
  failed_calls: number;
  error_message?: string | null;
  uploaded_by: string;
  created_at: string;
  completed_at?: string | null;
}

export interface SipCallSummary {
  id: string;
  capture_id: string;
  call_id: string;
  procedure_type: string;
  caller_uri?: string | null;
  callee_uri?: string | null;
  caller_msisdn?: string | null;
  callee_msisdn?: string | null;
  impu?: string | null;
  impi?: string | null;
  initial_method: string;
  final_response_code?: number | null;
  final_reason_phrase?: string | null;
  call_state: CallState;
  failure_node?: NetworkFunction | null;
  failure_node_name?: string | null;
  failure_packet_number?: number | null;
  start_time?: string | null;
  end_time?: string | null;
  duration_ms?: number | null;
  packet_count: number;
  has_media_rtp: boolean;
  compliance_score: number;
}

export interface ProtocolEventOut {
  id: number;
  frame_number: number;
  timestamp: string;
  rel_time_ms: number;
  protocol: string;
  transport?: string | null;
  src_ip: string;
  src_port?: number | null;
  dst_ip: string;
  dst_port?: number | null;
  src_nf: NetworkFunction;
  dst_nf: NetworkFunction;
  src_node_name?: string | null;
  dst_node_name?: string | null;
  call_id?: string | null;
  diam_session_id?: string | null;
  method_or_cmd?: string | null;
  response_code?: number | null;
  cseq?: string | null;
  is_request: boolean;
  is_error: boolean;
  summary: string;
  headers: Record<string, unknown>;
}

export interface DiameterSessionOut {
  id: string;
  session_id: string;
  application_id: number;
  interface_name: string;
  command_code: number;
  command_abbrev: string;
  origin_host?: string | null;
  destination_host?: string | null;
  origin_ip?: string | null;
  destination_ip?: string | null;
  public_identity?: string | null;
  user_name?: string | null;
  result_code?: number | null;
  experimental_result_code?: number | null;
  result_name?: string | null;
  is_error: boolean;
  request_frame?: number | null;
  answer_frame?: number | null;
  latency_ms?: number | null;
  correlation_method?: string | null;
  correlation_confidence?: number | null;
}

export interface ComplianceViolation {
  rule_id: string;
  spec_reference: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  title: string;
  description: string;
  frame_number?: number | null;
  node?: string | null;
}

export interface RootCauseOut {
  failure_node?: NetworkFunction | null;
  failure_node_name?: string | null;
  failure_reason: string;
  summary: string;
  likely_causes: string[];
  evidence_packets: number[];
  compliance_violations: ComplianceViolation[];
  recommended_checks: string[];
  confidence_score: number;
}

export interface LadderActor {
  id: string;
  label: string;
  nf_type: NetworkFunction;
  ip_address?: string | null;
}

export interface LadderStep {
  sequence: number;
  frame_number: number;
  timestamp: string;
  rel_time_ms: number;
  protocol: string;
  from_actor: string;
  to_actor: string;
  label: string;
  detail: string;
  is_request: boolean;
  is_error: boolean;
  response_code?: number | null;
}

export interface LadderDiagram {
  call_id: string;
  actors: LadderActor[];
  steps: LadderStep[];
  failure_node?: string | null;
  failure_label?: string | null;
  ascii_diagram: string;
  mermaid_diagram: string;
}

export interface SipCallDetail extends SipCallSummary {
  source_ip?: string | null;
  destination_ip?: string | null;
  q850_cause?: number | null;
  failure_node_ip?: string | null;
  metadata: Record<string, unknown>;
  events: ProtocolEventOut[];
  diameter_sessions: DiameterSessionOut[];
  root_cause?: RootCauseOut | null;
  ladder?: LadderDiagram | null;
}

export interface NetworkElement {
  id: string;
  name: string;
  nf_type: NetworkFunction;
  ip_address: string;
  port?: number | null;
  fqdn?: string | null;
  diameter_host?: string | null;
  diameter_realm?: string | null;
  site?: string | null;
  vendor?: string | null;
  description?: string | null;
  is_auto_discovered: boolean;
  created_at: string;
}

export interface NocOverview {
  total_captures: number;
  total_sip_calls: number;
  total_diameter_sessions: number;
  success_calls: number;
  failed_calls: number;
  success_rate_pct: number;
  calls_by_state: Record<string, number>;
  failures_by_node: Record<string, number>;
}

export interface CopilotMessage {
  role: "user" | "assistant";
  content: string;
}

export interface CopilotAskResponse {
  answer: string;
  failure_node?: string | null;
  reason?: string | null;
  evidence_packets: number[];
  recommended_checks: string[];
  compliance_references: string[];
  provider: string;
}
