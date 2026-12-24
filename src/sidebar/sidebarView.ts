import * as vscode from 'vscode';

function action(label: string, command: string, icon: string): vscode.TreeItem {
  const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
  item.command = { command, title: label };
  item.iconPath = new vscode.ThemeIcon(icon);
  return item;
}

export class SidebarActionsProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private static readonly items: vscode.TreeItem[] = [
    action('Open Security Dashboard', 'codered.openDashboard', 'dashboard'),
    action('Scan Entire Workspace', 'codered.scanWorkspace', 'search'),
    action('Scan Dependencies for Vulnerabilities', 'codered.scanDependencies', 'package')
  ];

  getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(): vscode.TreeItem[] {
    return SidebarActionsProvider.items;
  }
}
