// Copyright (c) 2026 Alan <alan.xiao@cionsiu.com>
// SPDX-License-Identifier: AGPL-3.0-only
import React from 'react';
import { ThemeTokens } from '../../hooks/useTheme';

interface FooterProps {
  ui: ThemeTokens;
}

export const Footer: React.FC<FooterProps> = ({ ui }) => (
  <footer className={`border-t ${ui.borderSubtle} py-4 mt-auto`}>
    <div className={`${ui.layoutContainer} flex items-center justify-center text-xs ${ui.textSecondary}`}>
      <span>
        Copyright © {new Date().getFullYear()}{' '}
        <a
          href="mailto:alan.xiao@cionsiu.com"
          className={`font-semibold hover:underline ${ui.textSky}`}
          title="Contact Alan"
        >
          Alan
        </a>
        {' · '}
        <a
          href="https://github.com/Cion-1221/LG-for-BGP/blob/main/LICENSE"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:underline"
          title="GNU Affero General Public License v3.0"
        >
          AGPL-3.0
        </a>
      </span>
    </div>
  </footer>
);
