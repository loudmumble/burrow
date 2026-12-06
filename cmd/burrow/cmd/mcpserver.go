package cmd

import (
	"context"
	"os"

	"github.com/loudmumble/burrow/internal/mcp"
	"github.com/spf13/cobra"
)

var mcpServerCmd = &cobra.Command{
	Use:   "mcp-server",
	Short: "Start native MCP (Model Context Protocol) server for AI agent integration",
	Long: `Start a stdio-based MCP server that communicates directly with the Burrow
REST API (using BURROW_API_URL and BURROW_API_TOKEN from the environment).

By default, only read-only visibility tools (burrow_sessions, burrow_session_info,
burrow_topology, burrow_scan) are registered. Pass --allow-write to also expose
operational tools (burrow_tunnels, burrow_routes, burrow_socks5).`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		allowWrite, _ := cmd.Flags().GetBool("allow-write")
		apiURL, _ := cmd.Flags().GetString("api-url")
		if apiURL == "" {
			apiURL = os.Getenv("BURROW_API_URL")
		}
		apiToken := os.Getenv("BURROW_API_TOKEN")

		client := mcp.NewAPIClient(apiURL, apiToken, true)
		srv := mcp.NewServer("burrow", version)
		mcp.RegisterNativeTools(srv, client, allowWrite)
		return srv.Run(context.Background())
	},
}

func init() {
	rootCmd.AddCommand(mcpServerCmd)
	mcpServerCmd.Flags().Bool("allow-write", false, "Enable operational write tools (burrow_tunnels, burrow_routes, burrow_socks5)")
	mcpServerCmd.Flags().String("api-url", "", "Burrow REST API URL (default: BURROW_API_URL or https://127.0.0.1:9099)")
}
