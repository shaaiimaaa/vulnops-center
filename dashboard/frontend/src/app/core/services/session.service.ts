import { Injectable } from '@angular/core';
import { BehaviorSubject } from 'rxjs';

import { TeamMember } from '../models/ticket.model';

// Lab only: who the user acts as in the ticket workflow (no login yet). The backend enforces the rules.
@Injectable({ providedIn: 'root' })
export class SessionService {
  private readonly storageKey = 'voc.actingAs';
  readonly user$ = new BehaviorSubject<TeamMember | null>(this.restore());

  get user(): TeamMember | null {
    return this.user$.value;
  }

  setUser(member: TeamMember | null): void {
    if (member) localStorage.setItem(this.storageKey, JSON.stringify(member));
    else localStorage.removeItem(this.storageKey);
    this.user$.next(member);
  }

  private restore(): TeamMember | null {
    try {
      const raw = localStorage.getItem(this.storageKey);
      return raw ? (JSON.parse(raw) as TeamMember) : null;
    } catch {
      return null;
    }
  }
}
