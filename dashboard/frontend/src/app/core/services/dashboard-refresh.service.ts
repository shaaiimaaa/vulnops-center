import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable, Subject, catchError, finalize, map, merge, of, shareReplay, switchMap, tap, throwError, timer } from 'rxjs';

@Injectable({ providedIn: 'root' })
export class DashboardRefreshService {
  readonly defaultIntervalMs = 45000;

  private readonly trigger$ = new Subject<void>();
  private readonly streams = new Map<string, Observable<unknown>>();
  private readonly loadingSubject = new BehaviorSubject<boolean>(false);
  private readonly lastSynchronizedSubject = new BehaviorSubject<Date | null>(null);

  readonly loading$ = this.loadingSubject.asObservable();
  readonly lastSynchronized$ = this.lastSynchronizedSubject.asObservable();

  poll<T>(key: string, loader: () => Observable<T>, intervalMs = this.defaultIntervalMs): Observable<T> {
    const existing = this.streams.get(key);
    if (existing) {
      return existing as Observable<T>;
    }

    const stream$ = merge(of(void 0), timer(0, intervalMs), this.trigger$.pipe(map(() => void 0))).pipe(
      switchMap(() => {
        this.loadingSubject.next(true);
        return loader().pipe(
          tap(() => this.lastSynchronizedSubject.next(new Date())),
          catchError((error) => {
            this.lastSynchronizedSubject.next(null);
            return throwError(() => error);
          }),
          finalize(() => this.loadingSubject.next(false)),
        );
      }),
      shareReplay({ bufferSize: 1, refCount: true }),
    );

    this.streams.set(key, stream$);
    return stream$ as Observable<T>;
  }

  refreshAll(): void {
    this.trigger$.next();
  }

  clear(key: string): void {
    this.streams.delete(key);
  }
}
