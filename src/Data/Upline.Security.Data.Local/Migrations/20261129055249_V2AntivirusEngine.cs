using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Upline.Security.Data.Local.Migrations
{
    /// <inheritdoc />
    public partial class V2AntivirusEngine : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "SignaturesVersion",
                table: "ScanResults",
                type: "TEXT",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Reasons",
                table: "ScannedFiles",
                type: "TEXT",
                maxLength: 4000,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "BytesScanned",
                table: "ScanJobs",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.AddColumn<int>(
                name: "SuspiciousFound",
                table: "ScanJobs",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddCheckConstraint(
                name: "CK_ScanJobs_V2Counters",
                table: "ScanJobs",
                sql: "\"SuspiciousFound\" >= 0 AND \"BytesScanned\" >= 0");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_ScanJobs_V2Counters",
                table: "ScanJobs");

            migrationBuilder.DropColumn(
                name: "SignaturesVersion",
                table: "ScanResults");

            migrationBuilder.DropColumn(
                name: "Reasons",
                table: "ScannedFiles");

            migrationBuilder.DropColumn(
                name: "BytesScanned",
                table: "ScanJobs");

            migrationBuilder.DropColumn(
                name: "SuspiciousFound",
                table: "ScanJobs");
        }
    }
}
