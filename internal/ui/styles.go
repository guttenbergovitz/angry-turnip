package ui

import (
	"github.com/charmbracelet/lipgloss"
)

// Styles holds predefined Lipgloss styles for Angry Turnip Fullscreen TUI.
type Styles struct {
	Header      lipgloss.Style
	Title       lipgloss.Style
	Subtitle    lipgloss.Style
	ActiveTab   lipgloss.Style
	InactiveTab lipgloss.Style
	FilterBar   lipgloss.Style
	StatusBar   lipgloss.Style
	KeyHint     lipgloss.Style
	ModalBox    lipgloss.Style
}

// DefaultStyles returns modern, high-contrast Lipgloss styles for Angry Turnip TUI.
func DefaultStyles() Styles {
	return Styles{
		Header: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#F8F8F2")).
			Background(lipgloss.Color("#BD93F9")).
			Padding(0, 1),

		Title: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#BD93F9")),

		Subtitle: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#6272A4")),

		ActiveTab: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#5F5FD7")).
			Padding(0, 2),

		InactiveTab: lipgloss.NewStyle().
			Foreground(lipgloss.AdaptiveColor{Light: "#3A3A3A", Dark: "#D0D0D0"}).
			Background(lipgloss.AdaptiveColor{Light: "#E4E4E4", Dark: "#3A3A3A"}).
			Padding(0, 2),

		FilterBar: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F8F8F2")).
			Background(lipgloss.Color("#44475A")).
			Padding(0, 1),

		StatusBar: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F8F8F2")).
			Background(lipgloss.Color("#282A36")).
			Padding(0, 1),

		KeyHint: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#50FA7B")),

		ModalBox: lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(lipgloss.Color("#50FA7B")).
			Background(lipgloss.Color("#282A36")).
			Padding(1, 3),
	}
}

// RenderPaneBorder creates a dynamically sized panel box with active/inactive highlights and title.
func RenderPaneBorder(title string, content string, width, height int, isActive bool) string {
	if width < 10 {
		width = 10
	}
	if height < 3 {
		height = 3
	}

	borderColor := "#6272A4"
	titleColor := "#8BE9FD"
	if isActive {
		borderColor = "#BD93F9"
		titleColor = "#50FA7B"
	}

	boxStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(borderColor)).
		Width(width - 2).
		Height(height - 2)

	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color(titleColor))

	header := titleStyle.Render(" " + title + " ")
	return boxStyle.Render(header + "\n" + content)
}
