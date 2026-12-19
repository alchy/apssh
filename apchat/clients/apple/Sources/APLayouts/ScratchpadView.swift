import SwiftUI
import APDesignSystem
import APCoreBridge

public struct ScratchpadView: View {
    @Environment(\.apTheme) private var theme
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif
    @Bindable private var viewModel: AppViewModel

    @State private var editorText: String = ""
    @State private var newPadTitle: String = ""
    @State private var isCreatingPad: Bool = false
    @State private var isRenamingPad: Bool = false
    @State private var renameText: String = ""
    @State private var showRevisions: Bool = true
    @State private var isShowingCompactRevisions: Bool = false

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            padTabsBar
            Divider().overlay(theme.borderSubtle)

            if let pad = viewModel.selectedScratchpad {
                if pad.hasConcurrentEditConflict, let banner = pad.conflictBannerText {
                    conflictBanner(banner)
                }

                #if os(iOS)
                if horizontalSizeClass == .compact {
                    NavigationStack {
                        editorPane(pad)
                            .navigationDestination(isPresented: $isShowingCompactRevisions) {
                                revisionsPane(pad)
                                    .navigationTitle("Historie revizí")
                            }
                    }
                } else {
                    HStack(spacing: 0) {
                        editorPane(pad)
                        if showRevisions {
                            Divider().overlay(theme.borderSubtle)
                            revisionsPane(pad)
                                .frame(width: 280)
                        }
                    }
                }
                #else
                HStack(spacing: 0) {
                    editorPane(pad)
                    if showRevisions {
                        Divider().overlay(theme.borderSubtle)
                        revisionsPane(pad)
                            .frame(width: 280)
                    }
                }
                #endif
            } else {
                emptyPadState
            }
        }
        .background(theme.bgCanvas)
        .onAppear {
            syncEditorFromSelection()
        }
        .onChange(of: viewModel.selectedScratchpadId) { _, _ in
            syncEditorFromSelection()
        }
    }

    private var padTabsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: theme.spacing.sm) {
                ForEach(viewModel.scratchpads) { pad in
                    let isSelected = pad.id == viewModel.selectedScratchpad?.id
                    Button {
                        viewModel.selectedScratchpadId = pad.id
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "doc.text.fill")
                                .font(.system(size: 11))
                            Text(pad.title)
                                .font(.system(size: 12.5, weight: isSelected ? .semibold : .medium))
                            Text("v\(pad.lamportCounter)")
                                .font(APTypography.mono(10.5, weight: .semibold))
                                .foregroundStyle(theme.textMuted)
                        }
                        .foregroundStyle(isSelected ? theme.textPrimary : theme.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            isSelected ? theme.bgActive : theme.bgSubtle,
                            in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(isSelected ? theme.accentBorder : theme.borderSubtle, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }

                if isCreatingPad {
                    HStack(spacing: 6) {
                        TextField("Název bloku…", text: $newPadTitle)
                            .textFieldStyle(.plain)
                            .font(APTypography.subheadline)
                            .frame(width: 140)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 4))
                            .onSubmit(confirmCreatePad)
                        Button("Vytvořit", action: confirmCreatePad)
                            .buttonStyle(.plain)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(theme.accent)
                    }
                } else {
                    Button {
                        isCreatingPad = true
                    } label: {
                        Label("Nový blok", systemImage: "plus")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(theme.accent)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 6)
                            .background(theme.accentSoft, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                Button {
                    #if os(iOS)
                    if horizontalSizeClass == .compact {
                        isShowingCompactRevisions = true
                    } else {
                        showRevisions.toggle()
                    }
                    #else
                    showRevisions.toggle()
                    #endif
                } label: {
                    Label("Revize", systemImage: "clock.arrow.circlepath")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(theme.textSecondary)
                        .padding(.horizontal, 8)
                        .frame(minHeight: 44)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, theme.spacing.lg)
            .padding(.vertical, theme.spacing.sm)
        }
        .background(theme.bgSurface)
    }

    private func conflictBanner(_ text: String) -> some View {
        HStack(spacing: theme.spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(theme.statusSleep)
            Text(text)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textPrimary)
            Spacer()
            Button("Zobrazit revize") {
                showRevisions = true
            }
            .buttonStyle(.plain)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(theme.statusSleep)
        }
        .padding(.horizontal, theme.spacing.lg)
        .padding(.vertical, 10)
        .background(theme.statusSleepBg)
        .overlay(alignment: .bottom) {
            Divider().overlay(theme.statusSleepBorder)
        }
    }

    private func editorPane(_ pad: APScratchpad) -> some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            HStack {
                if isRenamingPad {
                    TextField("Název", text: $renameText)
                        .textFieldStyle(.plain)
                        .font(APTypography.headline)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: 4))
                        .onSubmit {
                            viewModel.renameScratchpad(padId: pad.id, newTitle: renameText)
                            isRenamingPad = false
                        }
                    Button("Uložit") {
                        viewModel.renameScratchpad(padId: pad.id, newTitle: renameText)
                        isRenamingPad = false
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.accent)
                } else {
                    Text(pad.title)
                        .font(APTypography.headline)
                        .foregroundStyle(theme.textPrimary)
                    Button {
                        renameText = pad.title
                        isRenamingPad = true
                    } label: {
                        Image(systemName: "pencil")
                            .font(.system(size: 11.5))
                            .foregroundStyle(theme.textMuted)
                    }
                    .buttonStyle(.plain)
                    .help("Přejmenovat blok")
                }

                Spacer()

                StatusPill("Lamport #\(pad.lamportCounter) · Hranice slov", tone: .neutral, systemImage: "arrow.triangle.branch")
            }

            TextEditor(text: $editorText)
                .font(APTypography.body)
                .scrollContentBackground(.hidden)
                .padding(theme.spacing.md)
                .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
                .onChange(of: editorText) { _, newValue in
                    viewModel.handleScratchpadTextChange(padId: pad.id, newContent: newValue)
                }

            HStack {
                Text("Synchronizace na hranici slov · max 64 KiB · E2E šifrováno")
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
                Spacer()
                Button("Synchronizovat revizi") {
                    viewModel.commitScratchpadWordBoundary(padId: pad.id, newContent: editorText)
                }
                .buttonStyle(.plain)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .padding(.horizontal, 14)
                .frame(minHeight: 44)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }
        }
        .padding(theme.spacing.lg)
    }

    private func revisionsPane(_ pad: APScratchpad) -> some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader("Historie revizí (\(pad.revisions.count))")
                .padding(.horizontal, theme.spacing.md)
                .padding(.top, theme.spacing.md)

            ScrollView {
                LazyVStack(spacing: theme.spacing.sm) {
                    ForEach(pad.revisions) { rev in
                        VStack(alignment: .leading, spacing: 5) {
                            HStack {
                                Text("v\(rev.lamportCounter)")
                                    .font(APTypography.mono(11.5, weight: .bold))
                                    .foregroundStyle(rev.wasSupersededByConflict ? theme.statusSleep : theme.accent)
                                Text(rev.authorName)
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textPrimary)
                                    .lineLimit(1)
                                Spacer()
                                Text(rev.timestamp, style: .time)
                                    .font(APTypography.mono(10.5, weight: .regular))
                                    .foregroundStyle(theme.textMuted)
                            }
                            if rev.wasSupersededByConflict {
                                StatusPill("Přepsáno souběhem", tone: .sleep)
                            }
                            Text(rev.content)
                                .font(APTypography.subheadline)
                                .foregroundStyle(theme.textSecondary)
                                .lineLimit(3)
                        }
                        .padding(theme.spacing.sm)
                        .apCard(subtle: true)
                    }
                }
                .padding(.horizontal, theme.spacing.md)
                .padding(.bottom, theme.spacing.md)
            }
        }
        .background(theme.bgSurface)
    }

    private var emptyPadState: some View {
        VStack(spacing: theme.spacing.md) {
            Image(systemName: "doc.text.magnifyingglass")
                .font(.system(size: 28, weight: .light))
                .foregroundStyle(theme.textMuted)
            Text("Žádný sdílený Scratch-pad")
                .font(APTypography.headline)
                .foregroundStyle(theme.textPrimary)
            Button("Vytvořit první blok") {
                viewModel.createScratchpad(title: "Poznámky")
            }
            .buttonStyle(.plain)
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(theme.bubbleOutText)
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func syncEditorFromSelection() {
        editorText = viewModel.selectedScratchpad?.content ?? ""
    }

    private func confirmCreatePad() {
        viewModel.createScratchpad(title: newPadTitle)
        newPadTitle = ""
        isCreatingPad = false
        syncEditorFromSelection()
    }
}
