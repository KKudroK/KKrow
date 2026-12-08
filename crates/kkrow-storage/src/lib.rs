//! Schema v13 storage, single-pass cluster orchestration, KAIROS 9-verb provenance activity
//! materialization, strictly read-only queries (`AnalysisReader`), and standalone file recovery.

pub mod activities;
pub mod api_usage;
pub mod blob_store;
pub mod cluster;
pub mod code_store;
pub mod control_socket;
mod core_inventory;
pub mod credentials;
pub mod diff;
pub(crate) mod drift;
pub(crate) mod image_identity;
mod indicators;
pub mod ioc;
pub mod isolation;
mod kernel_inventory;
pub(crate) mod lineage;
mod lz4_block;
pub mod net;
pub mod pod_inventory;
pub mod reader;
pub mod recovery;
pub(crate) mod sessions;
mod timewait;
pub mod writer;

pub use blob_store::{
    addr_to_blob, blob_to_addr, blob_to_hex, parse_hex_addr, read_blob_by_hex, read_blob_bytes,
    SCHEMA_V13, SCHEMA_VERSION,
};
pub use cluster::{
    analyze_and_write_cluster, analyze_and_write_cluster_with_progress, analyze_single_node,
    analyze_single_node_with_progress, correlate_existing_node_dirs, correlate_nodes,
    ClusterWriteSummary, ConntrackRow, CorrelatedRelation, NodeInputSpec, NodeNetworkEvidence,
    NodeRunSummary, PodRow, SocketRow, TimewaitRow,
};
pub use code_store::{
    is_runtime_boilerplate_object, FunctionFlowArgument, FunctionFlowArgumentSource,
    FunctionFlowBlock, FunctionFlowCall, FunctionFlowEdge, FunctionFlowEvidence,
    FunctionFlowInputUse, StoredFunctionFlow,
};
pub use indicators::IndicatorCandidate;
pub use reader::{
    build_capabilities_catalog, ActivityEvidenceView, ActivityView, AnalysisReader, BindingFilter,
    BytesReadView, CallFlowNodeView, CallFlowView, CapabilitiesCatalog, CaptureNodeView,
    CarvedArtifactView, CodeAnomalyView, CodeEdgeView, CodeUnitDetailView, CodeUnitView,
    ConntrackDestinationBucket, ConntrackDestinationCounts, ConntrackFilter, ConntrackView,
    ContentBlobMetaView, CoverageView, DataBufferView, DiagnosticCounts, DiagnosticView,
    DriftFileView, ElfFileMappingView, ElfNoteView, ElfThreadView, EntityDetailView,
    FileExtentView, FileView, FindHitView, GoroutineView, HostAccessView, IndicatorFilter,
    IndicatorLookupTarget, IndicatorValueMatch, IndicatorView, InputView, KernelFieldReadView,
    KernelLogView, KernelStructureDetailView, KernelStructureView, KernelTypeLayoutView,
    MemoryExtentView, MemoryGapView, MemoryRegionView, NamespaceView, NeighborView, OpenFileView,
    Page, PeerRelationView, PipeView, PodCounts, PodDossierView, PodNamespaceView, PodView,
    ProcessCandidateView, ProcessView, QueryFilter, RelatedBlobRef, ReplicaDifferenceView,
    ResourceBindingView, RunSummaryView, RuntimeLinkView, RuntimeObjectView, RuntimeRootView,
    SecretSightingView, SecretView, SessionView, ShowCommandCapability, SocketFilterView,
    SocketOwnerView, SocketView, TableCountSummary, ThreadView, TimelineEntryView, ValueMatch,
    VmaView, DEFAULT_READER_LIMIT,
};
pub use recovery::{save_file, save_file_with_limit, SaveFileResult};
pub use writer::{
    new_run_id, resolve_isf_for_kernel, write_analysis_outputs, SingleNodeWriteSummary, WriteParams,
};
